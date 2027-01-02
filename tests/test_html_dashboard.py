#!/usr/bin/env python3
"""
檔案用途：驗證零外部依賴單檔互動式 HTML5 艦隊儀表板（scripts/radar_html.py 與 --export-html）之 CSP、離線邊界、XSS 跳脫、防禦性 CID 白名單與互動篩選邏輯。
設計邊界：全數使用 tempfile.TemporaryDirectory 與合成假資料，零網路呼叫、零寫入工作區外檔案、零個人真實路徑或會話 ID。
"""

from __future__ import annotations

from contextlib import redirect_stdout
from html.parser import HTMLParser
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT_DIR = os.path.join(REPO_ROOT, "scripts")
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import radar_html as rh  # noqa: E402
import resume_paused as rp  # noqa: E402


class _DashboardStructureParser(HTMLParser):
    """解析產出之 HTML5 文件以驗證標籤結構、CSP 標頭、零外部資源與零行內事件屬性。"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.meta_tags: list[dict[str, str]] = []
        self.scripts: list[tuple[dict[str, str], str]] = []
        self.styles: list[str] = []
        self.external_refs: list[tuple[str, str, str]] = []
        self.inline_event_attrs: list[tuple[str, str]] = []
        self.tags_seen: list[str] = []
        self.summary_cards: list[dict[str, str]] = []
        self.state_pills: list[dict[str, str]] = []
        self.project_pills: list[dict[str, str]] = []
        self.session_cards: int = 0
        self._active_raw_tag: str = ""
        self._active_attrs: dict[str, str] = {}
        self._raw_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_low = tag.lower()
        self.tags_seen.append(tag_low)
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}

        for attr_name in attr_map:
            if attr_name.startswith("on"):
                self.inline_event_attrs.append((tag_low, attr_name))

        for url_attr in ("src", "href", "action", "poster", "xlink:href"):
            val = attr_map.get(url_attr, "").strip()
            if val and not val.startswith("#") and not val.lower().startswith("data:"):
                self.external_refs.append((tag_low, url_attr, val))

        if tag_low == "meta":
            self.meta_tags.append(attr_map)
        elif tag_low in {"script", "style"}:
            self._active_raw_tag = tag_low
            self._active_attrs = attr_map
            self._raw_buf = []

        cls_tokens = set(attr_map.get("class", "").split())
        if "summary-card" in cls_tokens and "data-filter-state" in attr_map:
            self.summary_cards.append(attr_map)
        if "data-state-pill" in attr_map:
            self.state_pills.append(attr_map)
        if "data-project-idx" in attr_map:
            self.project_pills.append(attr_map)
        if tag_low == "article" and "session-card" in cls_tokens:
            self.session_cards += 1

    def handle_data(self, data: str) -> None:
        if self._active_raw_tag:
            self._raw_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_low = tag.lower()
        if self._active_raw_tag and tag_low == self._active_raw_tag:
            body = "".join(self._raw_buf)
            if tag_low == "script":
                self.scripts.append((self._active_attrs, body))
            elif tag_low == "style":
                self.styles.append(body)
            self._active_raw_tag = ""
            self._active_attrs = {}
            self._raw_buf = []


def _make_item(
    cid: str,
    category: str = "PAUSED_UNSTARTED",
    *,
    title: str = "Synthetic Task",
    project_name: str = "example-alpha",
    workspace_path: str = "/tmp/example/alpha",
    reason: str = "idle handoff",
    update_epoch: float = 1798280000.0,
    step_count: int = 3,
    model: str = "gemini-3.1-pro",
    incoming_relay: dict | None = None,
    worktree_conflicts: list[str] | None = None,
    enrichment: dict | None = None,
) -> rp.SessionAuditItem:
    return rp.SessionAuditItem(
        cid=cid,
        title=title,
        project_id="proj-synth",
        project_name=project_name,
        workspace_path=workspace_path,
        run_state="RUN_STATE_RUNNING" if category == "RUNNING" else "RUN_STATE_IDLE",
        category=category,
        reason=reason,
        update_epoch=update_epoch,
        step_count=step_count,
        model=model,
        incoming_relay=incoming_relay,
        worktree_conflicts=list(worktree_conflicts or []),
        enrichment=dict(enrichment or {}),
    )


class HtmlFleetDashboardTests(unittest.TestCase):
    def test_strict_csp_offline_assets_and_zero_unsafe_sinks(self) -> None:
        items = [
            _make_item("1111aaaa-paused", "PAUSED_UNSTARTED", project_name="alpha"),
            _make_item("2222bbbb-running", "RUNNING", project_name="beta"),
            _make_item("3333cccc-done", "DONE", project_name="gamma"),
        ]
        doc = rh.render_fleet_html(
            items,
            {"listed": 8, "superseded_skipped": 5},
            18.4,
            script_cmd="python3 scripts/resume_paused.py",
        )
        self.assertTrue(doc.startswith("<!DOCTYPE html>\n"))
        doc.encode("utf-8")

        parser = _DashboardStructureParser()
        parser.feed(doc)

        csp_metas = [
            m for m in parser.meta_tags if m.get("http-equiv", "").lower() == "content-security-policy"
        ]
        self.assertEqual(len(csp_metas), 1)
        self.assertEqual(
            csp_metas[0].get("content"),
            "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:",
        )

        scheme_metas = [m for m in parser.meta_tags if m.get("name", "").lower() == "color-scheme"]
        self.assertEqual(len(scheme_metas), 1)
        self.assertEqual(scheme_metas[0].get("content"), "light dark")

        # 確保完全無外部腳本、外部樣式、外部圖片或行內 on*= 事件處理器
        self.assertEqual(parser.external_refs, [])
        self.assertEqual(parser.inline_event_attrs, [])
        for forbidden_tag in ("iframe", "object", "embed", "link", "base"):
            self.assertNotIn(forbidden_tag, parser.tags_seen)

        # CSS 與 JS 皆不得含外部 URL、@import、網路請求 API 或危險 DOM sink
        combined_css = "\n".join(parser.styles)
        self.assertNotIn("@import", combined_css.lower())
        self.assertIsNone(re.search(r"url\(\s*['\"]?(?:https?:|//)", combined_css, re.IGNORECASE))
        self.assertNotIn("http://", doc)
        self.assertNotIn("https://", doc)

        exec_scripts = [
            body for attrs, body in parser.scripts if attrs.get("type", "").lower() != "application/json"
        ]
        self.assertEqual(len(exec_scripts), 2)
        for js_code in exec_scripts:
            for banned in (
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
                "new Function",
                "fetch(",
                "XMLHttpRequest",
                "WebSocket",
                "sendBeacon",
            ):
                self.assertNotIn(banned, js_code)

    def test_xss_neutralization_across_html_and_script_json_contexts(self) -> None:
        xss_vectors = (
            "</script><script>window.__xss=1</script>"
            "</ScRiPt ><sCrIpT>alert(2)</ScRiPt>"
            "<!--<script>alert(3)</script>-->"
            "\"><img src=x onerror=alert(4)>' autofocus onfocus='alert(5)"
            "&<svg/onload=alert(6)>\u2028LINE_SEP\u2029PARA_SEP\x00\x07\ud800\uffff"
        )
        evil_item = _make_item(
            cid="safe0001-xss-carrier",
            category="PAUSED_INTERRUPTED",
            title=xss_vectors,
            project_name=f"proj-{xss_vectors[:48]}",
            workspace_path=f"/tmp/ws/{xss_vectors}",
            reason=f"Stopped on {xss_vectors}",
            model=f"model-{xss_vectors[:32]}",
            update_epoch=float("nan"),
            enrichment={
                "git_branch": f"feat/{xss_vectors[:40]}",
                "git_head": "abc1234</script>",
                "git_dirty": True,
                "near_context_cliff": True,
                "last_ctx_tokens": 275000,
                "anchor_git_drift": True,
                "pr_number": 42,
                "pr_ready": False,
            },
            worktree_conflicts=[f"peer-{xss_vectors[:24]}"],
        )
        evil_cid_item = _make_item(
            cid="</script><img src=x onerror=alert(9)>",
            category="PAUSED_UNSTARTED",
            title="Evil CID Item",
            reason="Untrusted CID injection",
        )

        doc = rh.render_fleet_html(
            [evil_item, evil_cid_item],
            {"listed": 2, "superseded_skipped": 0},
            float("inf"),
            script_cmd="python3 scripts/resume_paused.py",
        )

        # 孤立 UTF-16 surrogate 與非有限浮點數均已被清理，必須能無損編碼為 UTF-8
        encoded = doc.encode("utf-8")
        self.assertGreater(len(encoded), 1000)

        # 原始 U+2028 / U+2029 / NUL / HTML 註解標籤絕不可未跳脫出現在輸出中
        self.assertNotIn("\u2028", doc)
        self.assertNotIn("\u2029", doc)
        self.assertNotIn("\x00", doc)
        self.assertNotIn("<!--", doc)
        self.assertNotIn("-->", doc)
        self.assertNotIn("<img", doc.lower())
        self.assertNotIn("<svg", doc.lower())

        parser = _DashboardStructureParser()
        parser.feed(doc)
        self.assertEqual(parser.inline_event_attrs, [])
        self.assertEqual(parser.external_refs, [])
        # 嚴格維持剛好 3 個 <script> 區塊（防閃爍 + JSON 資料 + 主互動腳本），且可執行腳本不含任何被注入之 payload
        self.assertEqual(len(parser.scripts), 3)
        for attrs, script_body in parser.scripts:
            if attrs.get("type", "").lower() != "application/json":
                self.assertNotIn("window.__xss", script_body)
                self.assertNotIn("alert(", script_body)

        json_blocks = [
            body for attrs, body in parser.scripts if attrs.get("id") == "radar-fleet-data"
        ]
        self.assertEqual(len(json_blocks), 1)
        raw_json_block = json_blocks[0]
        for forbidden_char in ("<", ">", "&", "\u2028", "\u2029"):
            self.assertNotIn(forbidden_char, raw_json_block)

        parsed_payload = json.loads(raw_json_block)
        self.assertEqual(len(parsed_payload["sessions"]), 2)
        blob0 = parsed_payload["sessions"][0]["search_blob"]
        self.assertIn("line_sep", blob0)
        self.assertIn("para_sep", blob0)

    def test_six_state_summary_badges_filters_and_defensive_cid_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            shared_ws = os.path.join(tmp, "shared-repo")
            other_ws = os.path.join(tmp, "other-repo")
            os.makedirs(shared_ws, exist_ok=True)
            os.makedirs(other_ws, exist_ok=True)

            items = [
                _make_item(
                    "a1000001-unstarted",
                    "PAUSED_UNSTARTED",
                    title="Ledger Migration",
                    project_name="billing-api",
                    workspace_path=shared_ws,
                    incoming_relay={"source_cid": "old-parent", "seq": 4},
                ),
                _make_item(
                    "b2000002-interrupted",
                    "PAUSED_INTERRUPTED",
                    title="Retry Queue · 續 #3",
                    project_name="billing-api",
                    workspace_path=shared_ws,
                    enrichment={
                        "git_branch": "feat/queue",
                        "git_head": "deadbeef1234",
                        "git_dirty": True,
                        "branch_merged": True,
                        "near_context_cliff": True,
                        "last_ctx_tokens": 268000,
                        "anchor_git_drift": True,
                        "pr_number": 27,
                        "pr_ready": True,
                    },
                ),
                _make_item(
                    "c3000003-pending-relay",
                    "PAUSED_PENDING_RELAY",
                    title="Relay Recovery (gen 2)",
                    project_name="web-console",
                    workspace_path=other_ws,
                ),
                _make_item(
                    "d4000004-waiting",
                    "WAITING_USER",
                    title="Choose Storage Engine",
                    project_name="web-console",
                    workspace_path=other_ws,
                ),
                _make_item(
                    "e5000005-blocked",
                    "BLOCKED_GATE",
                    title="Release Approval Gate",
                    project_name="infra-ops",
                    workspace_path=other_ws,
                ),
                _make_item(
                    "f6000006-running",
                    "RUNNING",
                    title="E2E Smoke Suite",
                    project_name="infra-ops",
                    workspace_path=other_ws,
                ),
                _make_item(
                    "g7000007-done",
                    "DONE",
                    title="Completed Cleanup",
                    project_name="infra-ops",
                    workspace_path=other_ws,
                ),
            ]

            doc = rh.render_fleet_html(
                items,
                {"listed": 20, "superseded_skipped": 13},
                12.5,
                script_cmd="python3 scripts/resume_paused.py",
                limit=120,
                max_age_hours=48.0,
            )

            parser = _DashboardStructureParser()
            parser.feed(doc)

            # 驗證 6 張狀態摘要卡片與所有對話卡片
            self.assertEqual(len(parser.summary_cards), 6)
            self.assertEqual(
                [c["data-filter-state"] for c in parser.summary_cards],
                [
                    "PAUSED_UNSTARTED",
                    "PAUSED_INTERRUPTED",
                    "PAUSED_PENDING_RELAY",
                    "WAITING_USER",
                    "BLOCKED_GATE",
                    "RUNNING_DONE",
                ],
            )
            self.assertEqual(parser.session_cards, 7)

            # 驗證狀態膠囊與專案膠囊（含 All Projects + 3 個合成專案）
            pill_keys = [p["data-state-pill"] for p in parser.state_pills]
            for expected_pill in (
                "ALL",
                "ACTIVE",
                "AUTO_RESUMABLE",
                "CONFLICTS",
                "PAUSED_UNSTARTED",
                "PAUSED_INTERRUPTED",
                "PAUSED_PENDING_RELAY",
                "WAITING_USER",
                "BLOCKED_GATE",
                "RUNNING",
                "DONE",
            ):
                self.assertIn(expected_pill, pill_keys)
            self.assertEqual(len(parser.project_pills), 4)

            # 驗證家譜深度徽章、未預填時自動偵測之同目錄衝突徽章與跨層富化徽章
            self.assertIn("gen#4", doc)
            self.assertIn("gen#3", doc)
            self.assertIn("gen#2", doc)
            self.assertIn("gen#1", doc)
            self.assertIn("CONFLICT:b2000002", doc)
            self.assertIn("CONFLICT:a1000001", doc)
            self.assertIn("git:feat/queue*@deadbee", doc)
            self.assertIn("MERGED", doc)
            self.assertIn("CTX&gt;=260K (268K)", doc)
            self.assertIn("GIT_DRIFT", doc)
            self.assertIn("PR#27 READY", doc)

            # 驗證一鍵複製指令保留非預設 --limit / --max-age-hours 並依狀態附加對應參數
            self.assertIn(
                "python3 scripts/resume_paused.py --resume --limit 120 --max-age-hours 48 --cid a1000001-unstarted",
                doc,
            )
            self.assertIn(
                "python3 scripts/resume_paused.py --resume --limit 120 --max-age-hours 48 --cid d4000004-waiting --prompt &quot;&lt;decision&gt;&quot;",
                doc,
            )
            self.assertIn(
                "python3 scripts/resume_paused.py --resume --limit 120 --max-age-hours 48 --cid e5000005-blocked --cross-vendor-review --prompt &quot;Continue fixing&quot;",
                doc,
            )
            # RUNNING 與 DONE 不應產生 --cid 續跑指令
            self.assertNotIn("--cid f6000006-running", doc)
            self.assertNotIn("--cid g7000007-done", doc)

    def test_defensive_cid_validation_blocks_flag_and_shell_injection(self) -> None:
        safe_cids = [
            "8f21c04a-unstarted-handoff",
            "00000000-1111-2222-3333-444444444444",
            "cid-0123456789abcdef01234567",
            "sess_01.alpha:v2",
            "A" * 128,
        ]
        for cid in safe_cids:
            self.assertTrue(rh.is_safe_cid(cid), cid)
            cmd = rh.build_resume_command(cid, "PAUSED_UNSTARTED", script_cmd="python3 resume_paused.py")
            self.assertEqual(cmd, f"python3 resume_paused.py --resume --cid {cid}")

        unsafe_cids = [
            "",
            "   ",
            "-rf",
            "--allow-worktree-collision",
            "abc; rm -rf /",
            "abc && whoami",
            "abc | cat /etc/passwd",
            "abc$(id)",
            "abc`id`",
            "abc' || true",
            'abc" || true',
            "abc\ndef",
            "abc\rdef",
            "abc\u2028def",
            "abc\u2029def",
            "abc def",
            "../traversal",
            "abc\\def",
            "A" * 129,
            None,
            12345,
        ]
        for bad in unsafe_cids:
            self.assertFalse(rh.is_safe_cid(bad), repr(bad))
            self.assertEqual(
                rh.build_resume_command(bad, "PAUSED_UNSTARTED", script_cmd="python3 resume_paused.py"),
                "",
            )

        # script_cmd 若夾帶換行或控制字元亦須 fail-closed
        self.assertEqual(
            rh.build_resume_command("valid1234", "PAUSED_UNSTARTED", script_cmd="python3 resume.py\nwhoami"),
            "",
        )
        self.assertEqual(
            rh.build_bulk_resume_command(script_cmd="python3 resume.py\u2028whoami"),
            "",
        )

        # 渲染含惡意 CID、控制字元偽造前綴或非字串 CID 之對話卡片時必須顯示封鎖提示並禁用按鈕，絕不輸出剝除後的 --cid
        with tempfile.TemporaryDirectory() as tmp_ws:
            bad_ctrl = _make_item("\x00e5000005", "PAUSED_UNSTARTED", workspace_path=tmp_ws)
            bad_bell = _make_item("aaaa\x071111", "PAUSED_INTERRUPTED", workspace_path=tmp_ws)
            bad_int = _make_item("placeholder", "PAUSED_UNSTARTED", workspace_path=tmp_ws)
            bad_int.cid = 12345  # type: ignore[assignment]
            bad_flag = _make_item("--allow-worktree-collision;whoami", "PAUSED_UNSTARTED", workspace_path=tmp_ws)
            bad_card_doc = rh.render_fleet_html(
                [bad_ctrl, bad_bell, bad_int, bad_flag],
                {"listed": 4, "superseded_skipped": 0},
                1.0,
                script_cmd="python3 resume_paused.py",
            )
            self.assertEqual(bad_card_doc.count("Unsafe CID blocked (shell copy disabled)"), 4)
            self.assertNotIn("--cid ", bad_card_doc)
            # 確保未清理原始 cid 鍵值仍能正確對應同工作區衝突徽章
            self.assertIn("CONFLICT:aaaa1111", bad_card_doc)
            self.assertIn("CONFLICT:e5000005", bad_card_doc)

        # 超長連續數字世代標記不得觸發 Python 3.11+ int_max_str_digits ValueError
        huge_digits = "9" * 5000
        huge_doc = rh.render_fleet_html(
            [
                _make_item("safe1111", "PAUSED_UNSTARTED", title=f"Task (gen #{huge_digits})"),
                _make_item("safe2222", "PAUSED_UNSTARTED", title=f"Task · 續 #{huge_digits}"),
            ],
            {"listed": 2, "superseded_skipped": 0},
            1.0,
            script_cmd="python3 resume_paused.py",
        )
        self.assertIn("gen#1", huge_doc)

    def test_client_js_runtime_interactions_when_node_available(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node runtime not installed; stdlib HTML/JSON tests already verified contract")

        items = [
            _make_item("aaaa1111", "PAUSED_UNSTARTED", title="Alpha Task", project_name="proj-one", reason="idle"),
            _make_item("bbbb2222", "BLOCKED_GATE", title="Beta Release", project_name="proj-two", reason="awaiting review"),
            _make_item("cccc3333", "DONE", title="Gamma Clean", project_name="proj-one", reason="shipped"),
            _make_item("dddd4444", "constructor", title="Proto Constructor", project_name="__proto__", reason="proto test"),
            _make_item("eeee5555", "toString", title="Proto ToString", project_name="constructor", reason="proto test"),
        ]
        doc = rh.render_fleet_html(
            items,
            {"listed": 5, "superseded_skipped": 0},
            5.0,
            script_cmd="python3 scripts/resume_paused.py",
        )
        parser = _DashboardStructureParser()
        parser.feed(doc)

        json_blob = next(body for attrs, body in parser.scripts if attrs.get("id") == "radar-fleet-data")
        main_js = [body for attrs, body in parser.scripts if attrs.get("type", "") != "application/json"][1]

        # 使用最小無網路 Node.js 測試樁驗證：語法正確、主題切換、狀態／專案膠囊篩選、即時搜尋與複製前 CID 攔截
        harness = """
const assert = require("assert");
const payloadRaw = __JSON_BLOB__;
const scriptSrc = __MAIN_JS__;

function makeEl(tag, attrs = {}, text = "") {
  return {
    tagName: tag.toUpperCase(),
    attributes: Object.assign({}, attrs),
    textContent: text,
    value: "",
    hidden: false,
    disabled: Boolean(attrs.disabled),
    offsetWidth: 10,
    nextElementSibling: null,
    listeners: {},
    setAttribute(k, v) { this.attributes[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; },
    removeAttribute(k) { delete this.attributes[k]; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    dispatch(ev, extra = {}) {
      const e = Object.assign({ target: this, defaultPrevented: false }, extra);
      for (const fn of (this.listeners[ev] || [])) fn(e);
    },
    closest(sel) {
      if (sel === "[data-state-pill]" && this.getAttribute("data-state-pill") !== null) return this;
      if (sel === "[data-project-idx]" && this.getAttribute("data-project-idx") !== null) return this;
      if (sel === ".summary-card[data-filter-state]" && this.getAttribute("data-filter-state") !== null) return this;
      if (sel === 'button[command^="--copy"]' && (this.getAttribute("command") || "").startsWith("--copy")) return this;
      return null;
    }
  };
}

const metaScheme = makeEl("meta", { name: "color-scheme", content: "light dark" });
const themeBtn = makeEl("button", { id: "theme-toggle", "aria-pressed": "false" });
const themeLabel = makeEl("span", { id: "theme-label" }, "Theme");
const searchInput = makeEl("input", { id: "session-search" });
const clearBtn = makeEl("button", { id: "clear-filters" });
const visibleCount = makeEl("span", { id: "visible-count" });
const emptyFilter = makeEl("div", { id: "empty-filter-state" });
const dataEl = makeEl("script", { id: "radar-fleet-data" }, payloadRaw);

const cards = [0, 1, 2, 3, 4].map((i) => makeEl("article", { class: "session-card", "data-session-idx": String(i) }));
const pillAll = makeEl("button", { "data-state-pill": "ALL", "aria-pressed": "true" });
const pillGate = makeEl("button", { "data-state-pill": "BLOCKED_GATE", "aria-pressed": "false" });
const pillActive = makeEl("button", { "data-state-pill": "ACTIVE", "aria-pressed": "false" });
const pillAuto = makeEl("button", { "data-state-pill": "AUTO_RESUMABLE", "aria-pressed": "false" });
const projAll = makeEl("button", { "data-project-idx": "__ALL__", "aria-pressed": "true" });
const proj0 = makeEl("button", { "data-project-idx": "0", "aria-pressed": "false" });

const cmd0 = makeEl("code", { id: "session-cmd-1" }, "python3 scripts/resume_paused.py --resume --cid aaaa1111");
const copyBtnValid = makeEl("button", { command: "--copy", commandfor: "session-cmd-1", "data-cid": "aaaa1111" });
const tipValid = makeEl("span", {});
copyBtnValid.nextElementSibling = tipValid;

const copyBtnTampered = makeEl("button", { command: "--copy", commandfor: "session-cmd-1", "data-cid": "aaaa1111;rm" });
const tipTampered = makeEl("span", {});
copyBtnTampered.nextElementSibling = tipTampered;

let copiedValues = [];
Object.defineProperty(globalThis, "navigator", {
  configurable: true,
  value: {
    clipboard: {
      writeText(t) { copiedValues.push(t); return Promise.resolve(); }
    }
  }
});
global.requestAnimationFrame = (fn) => fn();
const storage = {};
global.localStorage = {
  getItem: (k) => (k in storage ? storage[k] : null),
  setItem: (k, v) => { storage[k] = String(v); },
  removeItem: (k) => { delete storage[k]; }
};
const docEl = makeEl("html", {});
const byId = {
  "radar-fleet-data": dataEl,
  "session-search": searchInput,
  "clear-filters": clearBtn,
  "visible-count": visibleCount,
  "empty-filter-state": emptyFilter,
  "theme-toggle": themeBtn,
  "theme-label": themeLabel,
  "session-cmd-1": cmd0
};
global.window = {
  matchMedia: () => ({ matches: false, addEventListener() {} })
};
global.document = {
  documentElement: docEl,
  activeElement: null,
  listeners: {},
  getElementById: (id) => byId[id] || null,
  querySelector: (sel) => (sel === 'meta[name="color-scheme"]' ? metaScheme : null),
  querySelectorAll: (sel) => {
    if (sel === ".session-card") return cards;
    if (sel === "[data-state-pill]") return [pillAll, pillGate, pillActive, pillAuto];
    if (sel === "[data-project-idx]") return [projAll, proj0];
    if (sel === ".summary-card[data-filter-state]") return [];
    return [];
  },
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
  dispatchClick(target) {
    for (const fn of (this.listeners.click || [])) fn({ target, defaultPrevented: false });
  }
};

new Function(scriptSrc)();

assert.strictEqual(visibleCount.textContent, "Showing 5 of 5 leaf sessions");

// 1) 主題切換：預設跟隨系統亮色 -> 點擊覆寫為暗色 -> 再點還原系統預設（清除 data-theme 與 storage）
themeBtn.dispatch("click");
assert.strictEqual(docEl.getAttribute("data-theme"), "dark");
assert.strictEqual(metaScheme.getAttribute("content"), "dark");
assert.strictEqual(themeBtn.getAttribute("aria-pressed"), "true");
themeBtn.dispatch("click");
assert.strictEqual(docEl.getAttribute("data-theme"), null);
assert.strictEqual(metaScheme.getAttribute("content"), "light dark");
assert.strictEqual(themeBtn.getAttribute("aria-pressed"), "false");

// 2) 狀態膠囊篩選：點選 BLOCKED_GATE 僅顯示 1 筆；點選 AUTO_RESUMABLE 僅顯示真正 PAUSED_UNSTARTED（排除 constructor/toString 原型鍵）
document.dispatchClick(pillGate);
assert.strictEqual(cards.filter((c) => !c.hidden).length, 1);
assert.strictEqual(visibleCount.textContent, "Showing 1 of 5 leaf sessions");
document.dispatchClick(pillAuto);
assert.strictEqual(cards.filter((c) => !c.hidden).length, 1);
assert.strictEqual(cards[1].hidden, false);
assert.strictEqual(cards[2].hidden, true);
assert.strictEqual(cards[3].hidden, true);

// 3) Reset 按鈕還原全數 5 筆
clearBtn.dispatch("click");
assert.strictEqual(cards.filter((c) => !c.hidden).length, 5);

// 4) 即時文字搜尋 + Escape 清除
searchInput.value = "awaiting review";
searchInput.dispatch("input");
assert.strictEqual(cards.filter((c) => !c.hidden).length, 1);
searchInput.dispatch("keydown", { key: "Escape" });
assert.strictEqual(cards.filter((c) => !c.hidden).length, 5);

// 5) 複製按鈕：合法 CID 成功寫入剪貼簿；若 DOM data-cid 被竄改為含分號則當場阻擋
document.dispatchClick(copyBtnValid);
assert.deepStrictEqual(copiedValues, ["python3 scripts/resume_paused.py --resume --cid aaaa1111"]);
document.dispatchClick(copyBtnTampered);
assert.strictEqual(copiedValues.length, 1);
assert.strictEqual(copyBtnTampered.getAttribute("data-failed"), "");
"""
        harness_filled = harness.replace("__JSON_BLOB__", json.dumps(json_blob)).replace(
            "__MAIN_JS__", json.dumps(main_js)
        )
        proc = subprocess.run(
            [node_bin, "-e", harness_filled],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_cli_export_html_json_and_standalone_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws-alpha")
            os.makedirs(ws, exist_ok=True)
            it1 = _make_item("cccc1111", "PAUSED_UNSTARTED", title="Task One", project_name="alpha", workspace_path=ws)
            it2 = _make_item("dddd2222", "PAUSED_INTERRUPTED", title="Task Two", project_name="alpha", workspace_path=ws)
            stats = {"listed": 4, "superseded_skipped": 2, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0}

            html_scan_path = os.path.join(tmp, "nested", "fleet-scan.html")
            with mock.patch.object(rp, "audit_sessions", return_value=([it1, it2], stats)):
                # 1) --scan --export-html --json 應寫檔並於 JSON 回傳 html_path
                buf_json = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    ["resume_paused.py", "--scan", "--export-html", html_scan_path, "--json"],
                ):
                    with redirect_stdout(buf_json):
                        rc = rp.main()
                self.assertEqual(rc, 0)
                payload = json.loads(buf_json.getvalue())
                self.assertEqual(payload["html_path"], html_scan_path)
                self.assertTrue(os.path.isfile(html_scan_path))
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.lstat(html_scan_path).st_mode), 0o600)
                with open(html_scan_path, "r", encoding="utf-8") as f:
                    rendered = f.read()
                self.assertIn("CONFLICT:dddd2222", rendered)
                self.assertIn("CONFLICT:cccc1111", rendered)

                # 1b) 預置 symlink（含懸空 symlink）與 FIFO 必須 fail-closed 拒絕寫入，絕不覆寫目標檔案或阻塞
                victim_file = os.path.join(tmp, "victim.txt")
                with open(victim_file, "w", encoding="utf-8") as vf:
                    vf.write("KEEP_SAFE")
                symlink_path = os.path.join(tmp, "evil-link.html")
                os.symlink(victim_file, symlink_path)
                buf_sym = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    ["resume_paused.py", "--scan", "--export-html", symlink_path, "--json"],
                ):
                    with redirect_stdout(buf_sym):
                        rc_sym = rp.main()
                self.assertEqual(rc_sym, 2)
                sym_err = json.loads(buf_sym.getvalue())
                self.assertFalse(sym_err["ok"])
                self.assertEqual(sym_err["error_code"], "EXPORT_HTML_FAILED")
                with open(victim_file, "r", encoding="utf-8") as vf:
                    self.assertEqual(vf.read(), "KEEP_SAFE")

                dangling_link = os.path.join(tmp, "dangling-link.html")
                os.symlink(os.path.join(tmp, "nonexistent-target.txt"), dangling_link)
                with self.assertRaises(OSError):
                    rh.write_fleet_html_atomic(dangling_link, "<!DOCTYPE html><html></html>")
                self.assertFalse(os.path.exists(os.path.join(tmp, "nonexistent-target.txt")))

                if hasattr(os, "mkfifo"):
                    fifo_path = os.path.join(tmp, "trap.fifo.html")
                    os.mkfifo(fifo_path)
                    with self.assertRaises(OSError):
                        rh.write_fleet_html_atomic(fifo_path, "<!DOCTYPE html><html></html>")

                # 2) --scan --export-html 一般 Markdown 輸出應提示 HTML exported
                html_md_path = os.path.join(tmp, "fleet-md.html")
                buf_md = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    ["resume_paused.py", "--scan", "--export-html", html_md_path],
                ):
                    with redirect_stdout(buf_md):
                        rc_md = rp.main()
                self.assertEqual(rc_md, 0)
                self.assertIn(f"HTML exported: `{html_md_path}`", buf_md.getvalue())
                self.assertTrue(os.path.isfile(html_md_path))

                # 3) --resume --dry-run --export-html --json 亦應回傳 html_path
                html_res_path = os.path.join(tmp, "fleet-resume.html")
                buf_res = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    ["resume_paused.py", "--resume", "--dry-run", "--export-html", html_res_path, "--json"],
                ):
                    with redirect_stdout(buf_res):
                        rc_res = rp.main()
                self.assertEqual(rc_res, 0)
                res_payload = json.loads(buf_res.getvalue())
                self.assertEqual(res_payload["html_path"], html_res_path)
                self.assertTrue(os.path.isfile(html_res_path))

            # 4) 驗證 scripts/install.sh --standalone 會一併複製 radar_html.py，確保獨立安裝後可正常匯入
            fake_home = os.path.join(tmp, "fake-home")
            os.makedirs(fake_home, exist_ok=True)
            install_sh = os.path.join(SCRIPT_DIR, "install.sh")
            env = {**os.environ, "HOME": fake_home}
            proc = subprocess.run(
                ["sh", install_sh, "--standalone"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            installed_scripts = os.path.join(fake_home, ".gemini", "config", "skills", "resume-paused", "scripts")
            self.assertTrue(os.path.isfile(os.path.join(installed_scripts, "radar_html.py")))
            check_proc = subprocess.run(
                [sys.executable, os.path.join(installed_scripts, "resume_paused.py"), "--help"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(check_proc.returncode, 0, check_proc.stderr)
            self.assertIn("--export-html", check_proc.stdout)

    def test_empty_fleet_and_combined_svg_html_export(self) -> None:
        empty_doc = rh.render_fleet_html([], {}, 0.0, script_cmd="python3 resume_paused.py")
        self.assertIn('id="empty-fleet-state"', empty_doc)
        self.assertNotIn('id="bulk-resume-cmd"', empty_doc)
        self.assertIn("Showing 0 of 0 leaf sessions", empty_doc)

        with tempfile.TemporaryDirectory() as tmp:
            svg_p = os.path.join(tmp, "out.svg")
            html_p = os.path.join(tmp, "out.html")
            it = _make_item("eeee5555", "PAUSED_UNSTARTED")
            stats = {"listed": 1, "superseded_skipped": 0, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0}
            with mock.patch.object(rp, "audit_sessions", return_value=([it], stats)):
                buf = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    ["resume_paused.py", "--scan", "--export-svg", svg_p, "--export-html", html_p, "--json"],
                ):
                    with redirect_stdout(buf):
                        rc = rp.main()
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["svg_path"], svg_p)
            self.assertEqual(out["html_path"], html_p)
            self.assertTrue(os.path.isfile(svg_p))
            self.assertTrue(os.path.isfile(html_p))

    def test_post_merge_stalled_loop_watch_and_explain_guards(self) -> None:
        stalled_item = _make_item("dead1234", "PAUSED_INTERRUPTED", title="Stalled Task")
        stalled_item.retry_depth = 3
        stalled_item.stalled_loop = True
        doc = rh.render_fleet_html(
            [stalled_item],
            {"listed": 1, "superseded_skipped": 0},
            5.0,
            script_cmd="python3 scripts/resume_paused.py",
            max_age_hours=1000.004,
            max_retries=2,
        )
        self.assertIn("STALLED_LOOP (retry#3)", doc)
        self.assertIn(
            "python3 scripts/resume_paused.py --resume --max-age-hours 1000.004 --max-retries 2 --cid dead1234 --allow-stalled-loop --prompt &quot;&lt;after fixing root cause&gt;&quot;",
            doc,
        )
        self.assertIn("python3 scripts/resume_paused.py --resume --max-age-hours 1000.004 --max-retries 2", doc)

        with tempfile.TemporaryDirectory() as tmp:
            watch_html = os.path.join(tmp, "watch-fleet.html")
            stats = {"listed": 1, "superseded_skipped": 0, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0}
            with mock.patch.object(rp, "audit_sessions", return_value=([stalled_item], stats)):
                buf_w = io.StringIO()
                with redirect_stdout(buf_w):
                    rc_w = rp.main(["--watch", "0.01", "--max-iterations", "1", "--max-retries", "2", "--export-html", watch_html, "--json"])
                self.assertEqual(rc_w, 0)
                self.assertTrue(os.path.isfile(watch_html))
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.lstat(watch_html).st_mode), 0o600)
                with open(watch_html, "r", encoding="utf-8") as wf:
                    w_doc = wf.read()
                self.assertIn("STALLED_LOOP (retry#3)", w_doc)

                # --watch --export-html 遇到預置 symlink 亦必須 fail-closed 回傳 exit code 2 (EXPORT_HTML_FAILED)
                victim = os.path.join(tmp, "victim.txt")
                with open(victim, "w", encoding="utf-8") as vf:
                    vf.write("SAFE")
                bad_link = os.path.join(tmp, "watch-evil.html")
                os.symlink(victim, bad_link)
                buf_w_err = io.StringIO()
                with redirect_stdout(buf_w_err):
                    rc_w_err = rp.main(["--watch", "0.01", "--max-iterations", "1", "--export-html", bad_link, "--json"])
                self.assertEqual(rc_w_err, 2)
                err_obj = json.loads(buf_w_err.getvalue())
                self.assertEqual(err_obj["error_code"], "EXPORT_HTML_FAILED")
                with open(victim, "r", encoding="utf-8") as vf:
                    self.assertEqual(vf.read(), "SAFE")

            # --explain 唯讀診斷模式即使顯式傳入空字串 --export-html "" 亦必須拒絕（INVALID_ARGS, exit 2）
            buf_ex = io.StringIO()
            with redirect_stdout(buf_ex):
                rc_ex = rp.main(["--explain", "dead1234", "--export-html", "", "--json"])
            self.assertEqual(rc_ex, 2)
            self.assertEqual(json.loads(buf_ex.getvalue())["error_code"], "INVALID_ARGS")


if __name__ == "__main__":
    unittest.main()
