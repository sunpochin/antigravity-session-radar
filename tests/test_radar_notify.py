#!/usr/bin/env python3
"""
檔案用途：驗證純本機零 RPC 唯讀通知腳本 radar_notify.py 與 launchd plist 範本之偵測、去重、零個資與安全邊界。
設計邊界：僅使用 Python 3.9+ 標準函式庫與 100% 合成暫存資料（零真實家目錄路徑、零 UUID、零 token、零真實 transcript）。
"""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import io
import json
import os
import plistlib
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SCRIPTS_DIR = os.path.join(_REPO_ROOT, "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import radar_notify as rn  # noqa: E402
from radar_watch import SnapshotStateError  # noqa: E402


def _iso_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_transcript(
    brain_dir: str,
    cid: str,
    events: list[dict[str, object]],
    *,
    mtime: float,
) -> str:
    log_dir = os.path.join(brain_dir, cid, ".system_generated", "logs")
    os.makedirs(log_dir, exist_ok=True)
    tf = os.path.join(log_dir, "transcript.jsonl")
    with open(tf, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    os.utime(tf, (mtime, mtime))
    return tf


def _write_anchor_json(anchor_dir: str, subdir: str, filename: str, payload: dict[str, object]) -> str:
    target_dir = os.path.join(anchor_dir, subdir)
    os.makedirs(target_dir, exist_ok=True)
    fp = os.path.join(target_dir, filename)
    with open(fp, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    return fp


class RadarNotifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.brain = os.path.join(self.root, "brain")
        self.anchors = os.path.join(self.root, "anchors")
        self.state_file = os.path.join(self.anchors, ".radar-notify-state.json")
        os.makedirs(self.brain, exist_ok=True)
        os.makedirs(self.anchors, exist_ok=True)
        self.now = 1_800_000_000.0

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_zero_rpc_and_zero_credential_surface(self) -> None:
        src_path = os.path.join(_SCRIPTS_DIR, "radar_notify.py")
        with open(src_path, "r", encoding="utf-8") as f:
            source = f.read()
        tree = ast.parse(source, filename=src_path)

        imported_names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_names.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_names.add(node.module.split(".")[0])
                for alias in node.names:
                    imported_names.add(f"{node.module}.{alias.name}")

        self.assertNotIn("urllib", imported_names)
        self.assertNotIn("radar_rpc.call_conversation_rpc", imported_names)
        self.assertNotIn("radar_rpc.validate_loopback_url", imported_names)
        self.assertNotIn("ANTIGRAVITY_LS_ADDRESS", source)
        self.assertNotIn('os.getenv("ANTIGRAVITY_CSRF_TOKEN', source)

        # 以 AST 檢查實際註冊的 CLI 參數與執行常數，避免 docstring 說明「絕不執行續跑」誤判
        cli_flags: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        cli_flags.add(arg.value)
        self.assertNotIn("--resume", cli_flags)
        self.assertNotIn("resume_paused", imported_names)

    def test_plist_template_is_valid_safe_and_credential_free(self) -> None:
        plist_path = os.path.join(
            _REPO_ROOT,
            "examples",
            "launchd",
            "com.sunpochin.agy-session-radar-notify.plist",
        )
        with open(plist_path, "rb") as f:
            raw = f.read()
        text = raw.decode("utf-8")
        data = plistlib.loads(raw)

        self.assertEqual(data["StartInterval"], 600)
        self.assertIs(data["RunAtLoad"], False)
        self.assertIn("--once", data["ProgramArguments"])
        self.assertNotIn("--resume", data["ProgramArguments"])
        self.assertNotIn("EnvironmentVariables", data)
        self.assertNotIn("ANTIGRAVITY_CSRF_TOKEN", text)
        self.assertNotIn("/Users/", text)
        self.assertTrue(any("radar_notify.py" in str(arg) for arg in data["ProgramArguments"]))

    def test_baseline_silent_zero_pii_0600_and_dry_run_no_write(self) -> None:
        secret_prompt = "SYNTH_SECRET_PROMPT_DO_NOT_LOG_98765"
        raw_cid = "synth-interrupted-001"
        _write_transcript(
            self.brain,
            raw_cid,
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso_utc(self.now - 600), "content": secret_prompt},
                {"type": "GENERIC", "status": "DONE", "step_index": 5, "content": "tool done"},
            ],
            mtime=self.now - 500,
        )
        calls: list[tuple[str, str]] = []

        dry = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            dry_run=True,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(dry["event"], "baseline_initialized")
        self.assertFalse(dry["state_updated"])
        self.assertFalse(os.path.exists(self.state_file))
        self.assertEqual(calls, [])

        with mock.patch.dict(os.environ, {"ANTIGRAVITY_CSRF_TOKEN": "synth-tok", "ANTIGRAVITY_LS_ADDRESS": "http://127.0.0.1:9"}):
            res = rn.run_once(
                brain_dir=self.brain,
                anchor_dir=self.anchors,
                state_file=self.state_file,
                now_fn=lambda: self.now,
                notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
            )

        self.assertEqual(res["event"], "baseline_initialized")
        self.assertTrue(res["state_updated"])
        self.assertFalse(res["notified"])
        self.assertEqual(calls, [])
        self.assertEqual(res["tracked_count"], 1)

        mode = stat.S_IMODE(os.lstat(self.state_file).st_mode)
        self.assertEqual(mode, 0o600)
        with open(self.state_file, "r", encoding="utf-8") as f:
            state_raw = f.read()
        self.assertNotIn(raw_cid, state_raw)
        self.assertNotIn(secret_prompt, state_raw)
        self.assertNotIn(self.root, state_raw)
        self.assertNotIn(raw_cid, json.dumps(res))
        self.assertNotIn(secret_prompt, json.dumps(res))

    def test_dedup_recovery_and_new_step_crash_alert(self) -> None:
        raw_cid = "synth-crash-002"
        _write_transcript(
            self.brain,
            "synth-healthy-001",
            [
                {"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 2, "content": "All done."},
            ],
            mtime=self.now - 400,
        )
        calls: list[tuple[str, str]] = []

        # 初始化基準（此時只有健康對話，不應寫入空白追蹤列）
        init_res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(init_res["tracked_count"], 0)

        # 新中斷對話（尚在 min_idle_sec 寬限期內 -> 不應誤報）
        _write_transcript(
            self.brain,
            raw_cid,
            [{"type": "GENERIC", "status": "RUNNING", "step_index": 10, "content": "working"}],
            mtime=self.now - 30,
        )
        grace_res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(grace_res["new_alert_count"], 0)
        self.assertEqual(calls, [])

        # 超過寬限期 -> 通知一次
        _write_transcript(
            self.brain,
            raw_cid,
            [{"type": "GENERIC", "status": "RUNNING", "step_index": 10, "content": "working"}],
            mtime=self.now - 300,
        )
        alert_res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(alert_res["new_alert_count"], 1)
        self.assertEqual(alert_res["counts_by_kind"], {"PAUSED_INTERRUPTED": 1})
        self.assertTrue(alert_res["notified"])
        self.assertEqual(len(calls), 1)
        self.assertNotIn(raw_cid, calls[0][1])

        # 下一輪同樣停在 step 10 -> 去重，不再通知
        dup_res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 600,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(dup_res["new_alert_count"], 0)
        self.assertEqual(len(calls), 1)

        # 復原為 PLANNER_RESPONSE:DONE -> 清除 state_key
        _write_transcript(
            self.brain,
            raw_cid,
            [{"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 11, "content": "recovered"}],
            mtime=self.now - 200,
        )
        rec_res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 700,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(rec_res["new_alert_count"], 0)
        self.assertEqual(rec_res["tracked_count"], 0)

        # 後來在 step 20 再次中斷 -> 重新通知
        _write_transcript(
            self.brain,
            raw_cid,
            [{"type": "GENERIC", "status": "CANCELED", "step_index": 20, "content": ""}],
            mtime=self.now + 500,
        )
        second_res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 800,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(second_res["new_alert_count"], 1)
        self.assertEqual(len(calls), 2)

    def test_server_restart_filtering_and_recovery_preserves_restart_key(self) -> None:
        calls: list[tuple[str, str]] = []
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )

        # 模型與工具回覆引用片語不應誤報
        _write_transcript(
            self.brain,
            "synth-quote-001",
            [
                {
                    "type": "PLANNER_RESPONSE",
                    "source": "MODEL",
                    "status": "DONE",
                    "step_index": 3,
                    "created_at": _iso_utc(self.now - 10),
                    "content": "We saw stopped due to server restart in logs.",
                },
            ],
            mtime=self.now - 10,
        )
        quote_res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(quote_res["new_alert_count"], 0)

        # 真正的 SYSTEM_MESSAGE 重啟通知即使剛寫入（< min_idle_sec）也應立即提醒，且不與同輪中斷重複計次
        _write_transcript(
            self.brain,
            "synth-restart-001",
            [
                {
                    "type": "SYSTEM_MESSAGE",
                    "source": "SYSTEM",
                    "status": "DONE",
                    "step_index": 8,
                    "created_at": _iso_utc(self.now - 5),
                    "content": "[Message] sender=system content=[Notice] All your background tasks have been stopped due to server restart.",
                },
            ],
            mtime=self.now - 300,
        )
        r1 = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(r1["new_alert_count"], 1)
        self.assertEqual(r1["counts_by_kind"], {"SERVER_RESTART": 1})
        self.assertTrue(r1["alerts"][0]["active"])

        # 對話後續復原為 PLANNER_RESPONSE:DONE，仍須保留 restart_key 以免同筆重啟再洗版
        _write_transcript(
            self.brain,
            "synth-restart-001",
            [
                {
                    "type": "SYSTEM_MESSAGE",
                    "source": "SYSTEM",
                    "status": "DONE",
                    "step_index": 8,
                    "created_at": _iso_utc(self.now - 5),
                    "content": "[Message] sender=system content=[Notice] All your subagents and background tasks have been stopped due to server restart.",
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "step_index": 9,
                    "created_at": _iso_utc(self.now + 10),
                    "content": "Resumed cleanly.",
                },
            ],
            mtime=self.now + 10,
        )
        r2 = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 300,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(r2["new_alert_count"], 0)
        self.assertEqual(r2["tracked_count"], 1)

        # 同一對話發生第二次重啟（新 step_index / created_at）-> 重新提醒
        _write_transcript(
            self.brain,
            "synth-restart-001",
            [
                {
                    "type": "SYSTEM_MESSAGE",
                    "source": "SYSTEM",
                    "status": "DONE",
                    "step_index": 8,
                    "created_at": _iso_utc(self.now - 5),
                    "content": "[Notice] stopped due to server restart.",
                },
                {
                    "type": "SYSTEM_MESSAGE",
                    "source": "SYSTEM",
                    "status": "DONE",
                    "step_index": 15,
                    "created_at": _iso_utc(self.now + 400),
                    "content": "[Notice] All your background tasks have been stopped due to server restart.",
                },
            ],
            mtime=self.now + 400,
        )
        r3 = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 405,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(r3["new_alert_count"], 1)
        self.assertEqual(r3["counts_by_kind"], {"SERVER_RESTART": 1})

    def test_pending_relay_orphan_suppression_superseded_and_reactivation(self) -> None:
        calls: list[tuple[str, str]] = []
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )

        # 已交棒父對話（未重新發言）-> 不誤報中斷；同時替子對話建立已完成紀錄，避免測試把未啟動子對話混入斷言
        _write_transcript(
            self.brain,
            "synth-child-active",
            [{"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 1, "content": "child ok"}],
            mtime=self.now - 650,
        )
        _write_transcript(
            self.brain,
            "synth-child-old",
            [{"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 1, "content": "old child ok"}],
            mtime=self.now - 550,
        )
        _write_transcript(
            self.brain,
            "synth-parent-superseded",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso_utc(self.now - 900), "content": "start"},
                {"type": "GENERIC", "status": "DONE", "step_index": 4, "content": "relay"},
            ],
            mtime=self.now - 800,
        )
        _write_anchor_json(
            self.anchors,
            ".relays",
            "relay-superseded.json",
            {
                "source_cid": "synth-parent-superseded",
                "spawned_cid": "synth-child-active",
                "operation_id": "op-done-1",
                "created_at": self.now - 700,
            },
        )
        # 同 operation_id 的孤兒交易檔 -> 不應誤報 PAUSED_PENDING_RELAY
        _write_anchor_json(
            self.anchors,
            ".operations",
            "cid-orphan.json",
            {
                "source_cid": "synth-parent-superseded",
                "operation_id": "op-done-1",
                "phase": "writing",
                "updated_at": self.now - 700,
            },
        )
        # 尚未交棒的真卡死交易（超過 min_idle_sec）-> 應提醒 PAUSED_PENDING_RELAY
        _write_anchor_json(
            self.anchors,
            ".operations",
            "cid-stuck.json",
            {
                "source_cid": "synth-stuck-op",
                "operation_id": "op-stuck-9",
                "phase": "prepared",
                "updated_at": self.now - 400,
            },
        )
        # 已交棒但使用者後來重新發言的父對話 -> 解除抑制，若停住要提醒
        _write_transcript(
            self.brain,
            "synth-parent-reactivated",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso_utc(self.now - 300), "content": "follow up"},
                {"type": "GENERIC", "status": "ERROR", "step_index": 7, "content": "boom"},
            ],
            mtime=self.now - 250,
        )
        _write_anchor_json(
            self.anchors,
            ".relays",
            "relay-reactivated.json",
            {
                "source_cid": "synth-parent-reactivated",
                "spawned_cid": "synth-child-old",
                "operation_id": "op-old-2",
                "created_at": self.now - 600,
            },
        )

        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(
            res["counts_by_kind"],
            {"PAUSED_PENDING_RELAY": 1, "PAUSED_INTERRUPTED": 1},
        )
        with open(self.state_file, encoding="utf-8") as sf:
            self.assertNotIn("op-stuck-9", sf.read())

    def test_unstarted_skips_parked_idle_eof_gate_and_truncated_files(self) -> None:
        calls: list[tuple[str, str]] = []
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )

        # 刻意停放在 BLOCKED_GATE 的 idle 交接續集（Tier-2 EOF 契約）-> 不應誤報 PAUSED_UNSTARTED
        anchor_file = os.path.join(self.anchors, "note-parked.md")
        with open(anchor_file, "w", encoding="utf-8") as f:
            f.write(
                "## 5. Next\n"
                "Waiting for manual approval.\n"
                '<!-- radar-state:{"v":1,"state":"BLOCKED_GATE","reason":"manual_gate","gate":"release"} -->\n'
            )
        _write_anchor_json(
            self.anchors,
            ".relays",
            "relay-parked.json",
            {
                "source_cid": "synth-src-1",
                "spawned_cid": "synth-parked-idle",
                "operation_id": "op-parked",
                "snapshot_path": anchor_file,
                "created_at": self.now - 500,
            },
        )
        _write_transcript(
            self.brain,
            "synth-parked-idle",
            [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso_utc(self.now - 500), "content": "handoff"}],
            mtime=self.now - 500,
        )

        # 巨大檔案（超出 tail_bytes 視窗）即使尾端沒有 PLANNER_RESPONSE，也不能誤判為未啟動
        big_cid = "synth-big-001"
        big_events = [
            {"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 1, "content": "x" * 6000},
            {"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 2, "content": "done " + ("y" * 6000)},
        ]
        _write_transcript(self.brain, big_cid, big_events, mtime=self.now - 500)

        # 真正未啟動的新對話（完整讀取、0 個 PLANNER_RESPONSE、已逾寬限期）-> 應通知
        _write_transcript(
            self.brain,
            "synth-unstarted-real",
            [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "step_index": 0, "created_at": _iso_utc(self.now - 400), "content": "hello"}],
            mtime=self.now - 400,
        )

        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            tail_bytes=4096,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(res["counts_by_kind"], {"PAUSED_UNSTARTED": 1})

    def test_symlink_state_corrupt_recovery_and_failed_notify_retries(self) -> None:
        # symlink 狀態檔須 fail-closed
        target = os.path.join(self.root, "real-target.json")
        with open(target, "w", encoding="utf-8") as f:
            f.write("{}")
        sym_state = os.path.join(self.anchors, "sym-state.json")
        os.symlink(target, sym_state)
        with self.assertRaises(SnapshotStateError):
            rn.run_once(brain_dir=self.brain, anchor_dir=self.anchors, state_file=sym_state, now_fn=lambda: self.now)

        # 損毀 JSON 狀態檔須自我修復且重新建立基準（不發通知風暴）
        with open(self.state_file, "w", encoding="utf-8") as f:
            f.write("{corrupt")
        _write_transcript(
            self.brain,
            "synth-after-corrupt",
            [{"type": "GENERIC", "status": "DONE", "step_index": 3, "content": "tool"}],
            mtime=self.now - 400,
        )
        calls: list[tuple[str, str]] = []
        rec = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertTrue(rec.get("corrupt_recovered"))
        self.assertEqual(rec["event"], "baseline_initialized")
        self.assertEqual(calls, [])

        # 新事件若 osascript 失敗，不推進去重狀態，下一輪重試成功
        _write_transcript(
            self.brain,
            "synth-retry-notify",
            [{"type": "GENERIC", "status": "ERROR", "step_index": 4, "content": "err"}],
            mtime=self.now - 300,
        )
        fail_res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 100,
            notify_fn=lambda t, b: (False, "failed"),
        )
        self.assertFalse(fail_res["notified"])
        self.assertFalse(fail_res["state_updated"])
        self.assertEqual(fail_res["notify_status"], "failed")

        ok_res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 700,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertTrue(ok_res["notified"])
        self.assertTrue(ok_res["state_updated"])

    def test_symlink_transcript_skipped_and_osascript_uses_argv(self) -> None:
        outside = os.path.join(self.root, "outside.jsonl")
        with open(outside, "w", encoding="utf-8") as f:
            f.write(json.dumps({"type": "GENERIC", "status": "ERROR", "step_index": 1, "content": "x"}) + "\n")
        sym_log_dir = os.path.join(self.brain, "synth-symlink-conv", ".system_generated", "logs")
        os.makedirs(sym_log_dir, exist_ok=True)
        os.symlink(outside, os.path.join(sym_log_dir, "transcript.jsonl"))

        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(res["scanned_active_count"], 0)

        fake_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with mock.patch.object(rn.shutil, "which", return_value="/usr/bin/osascript"), mock.patch.object(
            rn.subprocess, "run", return_value=fake_proc
        ) as run_mock:
            ok, status = rn.send_macos_notification('Title "quoted"', 'Body with "quote" & $(id)')
        self.assertTrue(ok)
        self.assertEqual(status, "sent")
        cmd = run_mock.call_args.args[0]
        self.assertIn("on run argv", cmd)
        self.assertIn("--", cmd)
        self.assertEqual(cmd[-2:], ['Body with "quote" & $(id)', 'Title "quoted"'])
        self.assertFalse(run_mock.call_args.kwargs.get("shell", False))

        with mock.patch.object(rn.shutil, "which", return_value=None), mock.patch.object(
            rn.os.path, "isfile", return_value=False
        ):
            ok_unavail, status_unavail = rn.send_macos_notification("T", "B")
        self.assertFalse(ok_unavail)
        self.assertEqual(status_unavail, "unavailable")

    def test_cli_validation_and_whitespace_env_guard(self) -> None:
        buf = io.StringIO()
        with mock.patch.object(sys, "stdout", buf):
            rc = rn.main(["--once", "--json", "--max-age-hours", "-inf", "--brain-dir", self.brain, "--anchor-dir", self.anchors, "--state-file", self.state_file])
        self.assertEqual(rc, 2)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["error_code"], "INVALID_ARGS")

        buf2 = io.StringIO()
        with mock.patch.dict(os.environ, {rn.NOTIFY_STATE_ENV_VAR: "   "}), mock.patch.object(sys, "stdout", buf2):
            rc2 = rn.main(["--once", "--json", "--brain-dir", self.brain, "--anchor-dir", self.anchors])
        self.assertEqual(rc2, 1)
        self.assertEqual(json.loads(buf2.getvalue())["error_code"], "STATE_FILE_ERROR")

    def test_prune_entries_enforces_retention_and_entry_cap(self) -> None:
        old_key = rn._hash_token("old-synth", 24)
        entries = {old_key: {"state_key": "x", "restart_key": "", "pending_op_key": "", "mtime": self.now - rn.RETENTION_SECONDS - 10}}
        for idx in range(rn.MAX_STATE_ENTRIES + 5):
            entries[rn._hash_token(f"recent-{idx}", 24)] = {
                "state_key": "s",
                "restart_key": "",
                "pending_op_key": "",
                "mtime": self.now - idx,
            }
        pruned = rn._prune_entries(entries, self.now, max_bytes=10 * 1024 * 1024)
        self.assertNotIn(old_key, pruned)
        self.assertEqual(len(pruned), rn.MAX_STATE_ENTRIES)

    def test_osascript_nonzero_exit_returns_failed(self) -> None:
        failed_proc = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="err")
        with mock.patch.object(rn.shutil, "which", return_value="/usr/bin/osascript"), mock.patch.object(
            rn.subprocess, "run", return_value=failed_proc
        ):
            ok, status = rn.send_macos_notification("Title", "Body")
        self.assertFalse(ok)
        self.assertEqual(status, "failed")

    def test_section5_question_idle_anchor_uses_shared_classifier(self) -> None:
        """回歸 P1：尾行問號結尾的 idle 交接筆記須與 resume_paused.classify_leaf_session 一致判定為 WAITING_USER，不誤報 PAUSED_UNSTARTED。"""
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        anchor_file = os.path.join(self.anchors, "note-question.md")
        with open(anchor_file, "w", encoding="utf-8") as f:
            f.write("## 5. Next\nWhich region should be used?\n")
        _write_anchor_json(
            self.anchors,
            ".relays",
            "relay-question.json",
            {
                "source_cid": "synth-q-src",
                "spawned_cid": "synth-q-child",
                "operation_id": "op-q-1",
                "snapshot_path": anchor_file,
                "created_at": self.now - 500,
            },
        )
        _write_transcript(
            self.brain,
            "synth-q-src",
            [{"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 2, "content": "handed off"}],
            mtime=self.now - 500,
        )
        _write_transcript(
            self.brain,
            "synth-q-child",
            [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso_utc(self.now - 500), "content": "go"}],
            mtime=self.now - 500,
        )
        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(res["new_alert_count"], 0)

    def test_prune_entries_enforces_serialized_byte_budget(self) -> None:
        """回歸 P2：2,500 筆含完整鍵值的紀錄若超過 512 KiB，須依位元組預算修剪且不阻礙狀態保存與去重。"""
        full_entries: dict[str, dict[str, object]] = {}
        for idx in range(2500):
            full_entries[rn._hash_token(f"full-{idx}", 24)] = {
                "state_key": f"PAUSED_INTERRUPTED:{rn._hash_token(f's-{idx}', 16)}",
                "restart_key": rn._hash_token(f"r-{idx}", 16),
                "pending_op_key": f"{rn._hash_token(f'p-{idx}', 16)}:prepared",
                "mtime": self.now - idx,
            }
        raw_bytes = len(rn._encode_state_payload(full_entries, baseline_initialized=True, now_epoch=self.now))
        self.assertGreater(raw_bytes, rn.MAX_STATE_BYTES)

        saved_path = rn.save_notify_state(
            full_entries,
            baseline_initialized=True,
            state_file=self.state_file,
            now_epoch=self.now,
        )
        self.assertLessEqual(os.path.getsize(saved_path), rn.MAX_STATE_BYTES)
        loaded = rn.load_notify_state(state_file=self.state_file)
        # 最新一筆必須保留，最舊一筆應被優先淘汰
        self.assertIn(rn._hash_token("full-0", 24), loaded.entries)
        self.assertNotIn(rn._hash_token("full-2499", 24), loaded.entries)

    def test_unchanged_restart_does_not_alert_again_after_idle_grace(self) -> None:
        """回歸 P2：t=5s 觸發 SERVER_RESTART 後，同一份未變動對話於 t=301s 不得補發 PAUSED_UNSTARTED。"""
        calls: list[tuple[str, str]] = []
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        _write_transcript(
            self.brain,
            "synth-restart-only",
            [
                {
                    "type": "SYSTEM_MESSAGE",
                    "source": "SYSTEM",
                    "status": "DONE",
                    "step_index": 1,
                    "created_at": _iso_utc(self.now + 1),
                    "content": "[Message] sender=system content=[Notice] All your background tasks have been stopped due to server restart.",
                }
            ],
            mtime=self.now + 1,
        )
        first = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 5,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(first["counts_by_kind"], {"SERVER_RESTART": 1})

        later = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 301,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(later["new_alert_count"], 0)
        self.assertEqual(len(calls), 1)

    def test_resumed_tool_after_restart_keeps_idle_grace_period(self) -> None:
        """回歸 Round 2 P2：重啟通知後復工執行工具步驟時，寬限期內不得誤報 PAUSED_INTERRUPTED；唯有真正卡死逾寬限期才提醒。"""
        calls: list[tuple[str, str]] = []
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        restart_ev = {
            "type": "SYSTEM_MESSAGE",
            "source": "SYSTEM",
            "status": "DONE",
            "step_index": 1,
            "created_at": _iso_utc(self.now + 1),
            "content": "[Message] sender=system content=[Notice] All your background tasks have been stopped due to server restart.",
        }
        _write_transcript(self.brain, "synth-resume-after-restart", [restart_ev], mtime=self.now + 1)
        r1 = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 5,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(r1["counts_by_kind"], {"SERVER_RESTART": 1})

        # 復工追加一個 RUNNING 工具步驟，距 mtime 僅 1 秒（< min_idle_sec=120）-> 不應誤報
        _write_transcript(
            self.brain,
            "synth-resume-after-restart",
            [
                restart_ev,
                {"type": "GENERIC", "status": "RUNNING", "step_index": 2, "content": "working"},
            ],
            mtime=self.now + 19,
        )
        r2 = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 20,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(r2["new_alert_count"], 0)
        self.assertEqual(len(calls), 1)

        # 若該工具步驟真的卡住超過寬限期 -> 仍應正確發出 PAUSED_INTERRUPTED 提醒
        r3 = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now + 300,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(r3["counts_by_kind"], {"PAUSED_INTERRUPTED": 1})
        self.assertEqual(len(calls), 2)

    def test_truncated_reactivated_parent_is_not_suppressed(self) -> None:
        """回歸 P2：交棒後使用者重新發言被超過 tail_bytes 的工具輸出推出尾端時，不得誤判為仍被取代。"""
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        _write_transcript(
            self.brain,
            "synth-trunc-child",
            [{"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 1, "content": "done"}],
            mtime=self.now - 500,
        )
        _write_anchor_json(
            self.anchors,
            ".relays",
            "relay-trunc.json",
            {
                "source_cid": "synth-trunc-parent",
                "spawned_cid": "synth-trunc-child",
                "operation_id": "op-trunc-1",
                "created_at": self.now - 600,
            },
        )
        _write_transcript(
            self.brain,
            "synth-trunc-parent",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso_utc(self.now - 400), "content": "resume work"},
                {"type": "GENERIC", "status": "DONE", "step_index": 10, "content": "z" * 6000},
                {"type": "GENERIC", "status": "ERROR", "step_index": 11, "content": "failed"},
            ],
            mtime=self.now - 300,
        )
        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            tail_bytes=4096,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(res["counts_by_kind"], {"PAUSED_INTERRUPTED": 1})

    def test_empty_transcript_for_unparked_relay_child_alerts_unstarted(self) -> None:
        """回歸 P2：未停放的 idle relay 子對話若已有 0-byte transcript.jsonl，逾寬限期仍須提醒 PAUSED_UNSTARTED。"""
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        _write_transcript(
            self.brain,
            "synth-empty-src",
            [{"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 1, "content": "handoff"}],
            mtime=self.now - 500,
        )
        _write_anchor_json(
            self.anchors,
            ".relays",
            "relay-empty-child.json",
            {
                "source_cid": "synth-empty-src",
                "spawned_cid": "synth-empty-child",
                "operation_id": "op-empty-1",
                "created_at": self.now - 500,
            },
        )
        log_dir = os.path.join(self.brain, "synth-empty-child", ".system_generated", "logs")
        os.makedirs(log_dir, exist_ok=True)
        empty_tf = os.path.join(log_dir, "transcript.jsonl")
        with open(empty_tf, "w", encoding="utf-8"):
            pass
        os.utime(empty_tf, (self.now - 500, self.now - 500))

        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(res["counts_by_kind"], {"PAUSED_UNSTARTED": 1})

    def test_oversized_final_error_event_triggers_paused_interrupted_and_oversized_done_stays_healthy(self) -> None:
        """回歸 Round 3 P2：最後一筆 JSONL 事件超過 256 KiB tail 時仍須正確辨識 ERROR 與健康 DONE。"""
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        _write_transcript(
            self.brain,
            "synth-oversized-err",
            [
                {"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 1, "content": "ok"},
                {"type": "GENERIC", "status": "ERROR", "step_index": 2, "content": "e" * 300_000},
            ],
            mtime=self.now - 300,
        )
        _write_transcript(
            self.brain,
            "synth-oversized-done",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso_utc(self.now - 400), "content": "hi"},
                {"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 2, "content": "d" * 300_000},
            ],
            mtime=self.now - 300,
        )
        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(res["counts_by_kind"], {"PAUSED_INTERRUPTED": 1})

    def test_sink_relay_cycle_preserves_interrupted_candidates(self) -> None:
        """回歸 Round 3 P2：A -> B -> A 純循環 relay 無循環外活躍後代時，兩者皆不可被抑制。"""
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        for cid in ("synth-cycle-a", "synth-cycle-b"):
            _write_transcript(
                self.brain,
                cid,
                [{"type": "GENERIC", "status": "ERROR", "step_index": 1, "content": "boom"}],
                mtime=self.now - 400,
            )
        _write_anchor_json(
            self.anchors,
            ".relays",
            "relay-a-to-b.json",
            {
                "source_cid": "synth-cycle-a",
                "spawned_cid": "synth-cycle-b",
                "operation_id": "op-cyc-1",
                "created_at": self.now - 300,
            },
        )
        _write_anchor_json(
            self.anchors,
            ".relays",
            "relay-b-to-a.json",
            {
                "source_cid": "synth-cycle-b",
                "spawned_cid": "synth-cycle-a",
                "operation_id": "op-cyc-2",
                "created_at": self.now - 300,
            },
        )
        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(res["counts_by_kind"], {"PAUSED_INTERRUPTED": 2})

    def test_idempotent_relay_parent_followup_superseded_by_child_activity(self) -> None:
        """回歸 P1：冪等 relay 重用時，若父對話後續補問但子對話有更新的 USER_EXPLICIT 發言，父對話仍須判定已被接棒而不誤報中斷。"""
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        relay_ts = self.now - 600
        _write_anchor_json(
            self.anchors,
            ".relays",
            "relay-idemp.json",
            {
                "source_cid": "synth-idemp-parent",
                "spawned_cid": "synth-idemp-child",
                "operation_id": "op-idemp-1",
                "created_at": relay_ts,
            },
        )
        _write_transcript(
            self.brain,
            "synth-idemp-parent",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso_utc(relay_ts + 50), "content": "follow up"},
                {"type": "GENERIC", "status": "DONE", "step_index": 2, "content": "handoff"},
            ],
            mtime=relay_ts + 60,
        )
        _write_transcript(
            self.brain,
            "synth-idemp-child",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso_utc(relay_ts + 120), "content": "continue"},
                {"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 1, "content": "finished"},
            ],
            mtime=relay_ts + 130,
        )
        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(res["new_alert_count"], 0)

    def test_oversized_done_event_with_content_before_status_stays_healthy(self) -> None:
        """回歸 P2：超大終端事件即使 content 排在 status 前方（超過 4 KiB），仍須正確解析為 DONE 而非誤報中斷。"""
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        log_dir = os.path.join(self.brain, "synth-oversized-order", ".system_generated", "logs")
        os.makedirs(log_dir, exist_ok=True)
        tf = os.path.join(log_dir, "transcript.jsonl")
        # 刻意將 content 放在 status 之前（不經 sort_keys 重排）
        big_line = (
            '{"type":"PLANNER_RESPONSE","content":"'
            + ("d" * 300_000)
            + '","status":"DONE","step_index":2}\n'
        )
        with open(tf, "w", encoding="utf-8") as f:
            f.write('{"type":"USER_INPUT","source":"USER_EXPLICIT","content":"go"}\n')
            f.write(big_line)
        os.utime(tf, (self.now - 300, self.now - 300))

        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(res["new_alert_count"], 0)

    def test_restart_without_step_index_does_not_re_alert_when_tail_slides(self) -> None:
        """回歸 P2：缺少 step_index 的重啟事件在後續輸出推進滑動 tail 視窗時，不得因相對行號改變而重複通知。"""
        calls: list[tuple[str, str]] = []
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            tail_bytes=2048,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        ev1 = {
            "type": "GENERIC",
            "status": "DONE",
            "content": "a" * 900,
        }
        restart_no_step = {
            "type": "SYSTEM_MESSAGE",
            "source": "SYSTEM",
            "status": "DONE",
            "created_at": _iso_utc(self.now + 1),
            "content": "[Message] sender=system content=[Notice] All your background tasks have been stopped due to server restart.",
        }
        _write_transcript(self.brain, "synth-slide-restart", [ev1, restart_no_step], mtime=self.now + 1)
        r1 = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            tail_bytes=2048,
            now_fn=lambda: self.now + 5,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(r1["counts_by_kind"], {"SERVER_RESTART": 1})

        # 追加足以讓滑動視窗丟棄 ev1 的完成回覆，改變 restart_no_step 的相對 idx，但不應重複通知
        _write_transcript(
            self.brain,
            "synth-slide-restart",
            [
                ev1,
                {"type": "GENERIC", "status": "DONE", "content": "b" * 900},
                restart_no_step,
                {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "c" * 300},
            ],
            mtime=self.now + 10,
        )
        r2 = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            tail_bytes=2048,
            now_fn=lambda: self.now + 20,
            notify_fn=lambda t, b: (calls.append((t, b)) or (True, "sent")),
        )
        self.assertEqual(r2["new_alert_count"], 0)
        self.assertEqual(len(calls), 1)

    def test_overflowing_json_epoch_triggers_corrupt_recovery(self) -> None:
        """回歸 CodeRabbit：狀態檔內含 10**400 溢位整數時間戳（頂層或項目 mtime）時須安全回復基準而非拋出 OverflowError。"""
        big_int = 10**400
        key = rn._hash_token("overflow-synth", 24)
        for payload in (
            f'{{"version":1,"updated_epoch":{big_int},"baseline_initialized":true,"notified_events":{{}}}}',
            f'{{"version":1,"updated_epoch":1700000000,"baseline_initialized":true,"notified_events":{{"{key}":{{"state_key":"s","restart_key":"","pending_op_key":"","mtime":{big_int}}}}}}}',
        ):
            with open(self.state_file, "w", encoding="utf-8") as f:
                f.write(payload)
            os.chmod(self.state_file, 0o600)
            res = rn.run_once(
                brain_dir=self.brain,
                anchor_dir=self.anchors,
                state_file=self.state_file,
                now_fn=lambda: self.now,
                notify_fn=lambda t, b: (True, "sent"),
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["corrupt_recovered"])
            self.assertEqual(res["event"], "baseline_initialized")

    def test_oversized_terminal_system_restart_triggers_immediate_alert(self) -> None:
        """回歸 CodeRabbit：超過 tail_bytes 的終端 SYSTEM_MESSAGE 重啟事件亦須走共用分類器並立即觸發 SERVER_RESTART。"""
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        _write_transcript(
            self.brain,
            "synth-oversized-restart",
            [
                {"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 1, "content": "ok"},
                {
                    "type": "SYSTEM_MESSAGE",
                    "source": "SYSTEM",
                    "status": "DONE",
                    "step_index": 2,
                    "created_at": _iso_utc(self.now - 5),
                    "content": "stopped due to server restart " + ("x" * 300_000),
                },
            ],
            mtime=self.now - 5,
        )
        res = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(res["counts_by_kind"], {"SERVER_RESTART": 1})
        self.assertTrue(res["alerts"][0]["active"])

    def test_retention_follows_max_age_and_byte_cap_eviction_does_not_realert(self) -> None:
        """回歸 CodeRabbit：長 --max-age-hours 舊紀錄不得被 30 天保留期提前淘汰，且容量淘汰後重複掃描不得重發警報。"""
        old_mtime = self.now - 31 * 86400.0
        _write_transcript(
            self.brain,
            "synth-old-31d",
            [
                {"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 1, "content": "ok"},
                {"type": "GENERIC", "status": "ERROR", "step_index": 2, "content": "boom"},
            ],
            mtime=old_mtime,
        )
        r_init = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            max_age_hours=8760.0,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(r_init["event"], "baseline_initialized")
        self.assertEqual(r_init["tracked_count"], 1)
        r_repeat = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            max_age_hours=8760.0,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(r_repeat["new_alert_count"], 0)

        # 容量淘汰水位線：已超過 512 KiB 被淘汰的舊事件不應在下次掃描重新觸發提醒
        full_entries: dict[str, dict[str, object]] = {}
        for idx in range(2500):
            full_entries[rn._hash_token(f"wm-{idx}", 24)] = {
                "state_key": f"PAUSED_INTERRUPTED:{rn._hash_token(f's-{idx}', 16)}",
                "restart_key": rn._hash_token(f"r-{idx}", 16),
                "pending_op_key": f"{rn._hash_token(f'p-{idx}', 16)}:prepared",
                "mtime": self.now - idx - 100,
            }
        rn.save_notify_state(
            full_entries,
            baseline_initialized=True,
            state_file=self.state_file,
            now_epoch=self.now,
        )
        loaded = rn.load_notify_state(state_file=self.state_file)
        self.assertGreater(loaded.evicted_through_epoch, 0.0)
        evicted_ev = rn.DetectedSessionEvent(
            cid_hash=rn._hash_token("wm-2499", 24),
            state_kind="PAUSED_INTERRUPTED",
            state_key=f"PAUSED_INTERRUPTED:{rn._hash_token('s-2499', 16)}",
            mtime=self.now - 2499 - 100,
        )
        alerts, _, _, wm = rn._compute_diff_and_next_state(
            loaded,
            {evicted_ev.cid_hash: evicted_ev},
            now_epoch=self.now,
        )
        self.assertEqual(alerts, [])
        self.assertEqual(wm, loaded.evicted_through_epoch)

        # 回歸 Codex P2 + Option B：較舊 transcript（含歷史 restart 與中斷）上新增的近期 numeric-epoch pending_op
        # 僅應觸發 PAUSED_PENDING_RELAY 一次，不得重發舊訊號，且第二次掃描不得重複提醒
        _write_transcript(
            self.brain,
            "synth-old-healthy-with-new-op",
            [
                {
                    "type": "SYSTEM_MESSAGE",
                    "source": "SYSTEM",
                    "status": "DONE",
                    "step_index": 1,
                    "created_at": _iso_utc(loaded.evicted_through_epoch - 600),
                    "content": "stopped due to server restart",
                },
                {"type": "GENERIC", "status": "ERROR", "step_index": 2, "content": "old error"},
            ],
            mtime=loaded.evicted_through_epoch - 500,
        )
        ops_dir = os.path.join(self.anchors, ".operations")
        os.makedirs(ops_dir, exist_ok=True)
        with open(os.path.join(ops_dir, "cid-new-op.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "source_cid": "synth-old-healthy-with-new-op",
                    "operation_id": "op-after-eviction",
                    "phase": "prepared",
                    "updated_at": self.now - 180,
                },
                f,
            )
        r_new_op = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(r_new_op["counts_by_kind"], {"PAUSED_PENDING_RELAY": 1})
        r_new_op_repeat = rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(r_new_op_repeat["new_alert_count"], 0)

        # 回歸 Option B P1：異常未來時間戳不得污染保留期、項目 mtime 或 evicted_through_epoch，且 run_once 須主動修復磁碟上的未來水位線
        future_entries = dict(full_entries)
        future_key = rn._hash_token("future-poison", 24)
        future_entries[future_key] = {
            "state_key": "PAUSED_INTERRUPTED:future",
            "restart_key": "",
            "pending_op_key": "",
            "mtime": self.now + 10 * 86400.0,
        }
        pruned_future, clamped_wm = rn._prune_entries_with_watermark(
            future_entries,
            self.now,
            max_bytes=rn.MAX_STATE_BYTES,
            prev_evicted_through_epoch=self.now + 5 * 86400.0,
        )
        self.assertLessEqual(clamped_wm, self.now)
        self.assertLessEqual(pruned_future[future_key]["mtime"], self.now + rn.FUTURE_SKEW_GRACE_SEC)

        # 直接寫入未來水位線並執行 run_once，驗證不壓制真實中斷且寫回鉗制後的水位線
        heal_state_file = os.path.join(self.root, "heal-state.json")
        with open(heal_state_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "version": rn.NOTIFY_SCHEMA_VERSION,
                    "updated_epoch": self.now,
                    "baseline_initialized": True,
                    "evicted_through_epoch": self.now + 5 * 86400.0,
                    "notified_events": {},
                },
                f,
            )
        os.chmod(heal_state_file, 0o600)
        heal_res = rn.run_once(
            brain_dir=os.path.join(self.root, "empty-brain"),
            anchor_dir=os.path.join(self.root, "empty-anc"),
            state_file=heal_state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertTrue(heal_res["state_updated"])
        healed = rn.load_notify_state(state_file=heal_state_file)
        self.assertLessEqual(healed.evicted_through_epoch, self.now)

        # 回歸 Option B P1：亞毫秒 APFS 時間戳（如 .1234）須統一量化，避免水位線四捨五入向下造成無限重報
        subms_mtime = self.now - 500 + 0.1234
        subms_state_file = os.path.join(self.root, "subms-state.json")
        with open(subms_state_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "version": rn.NOTIFY_SCHEMA_VERSION,
                    "updated_epoch": self.now,
                    "baseline_initialized": True,
                    "evicted_through_epoch": round(subms_mtime, 3),
                    "notified_events": {},
                },
                f,
            )
        os.chmod(subms_state_file, 0o600)
        subms_brain = os.path.join(self.root, "subms-brain")
        _write_transcript(
            subms_brain,
            "synth-subms-evicted",
            [{"type": "GENERIC", "status": "ERROR", "step_index": 1, "content": "err"}],
            mtime=subms_mtime,
        )
        subms_res = rn.run_once(
            brain_dir=subms_brain,
            anchor_dir=os.path.join(self.root, "empty-anc"),
            state_file=subms_state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertEqual(subms_res["new_alert_count"], 0)

    def test_concurrent_run_once_serializes_delivery_and_dry_run_skips_lockfile(self) -> None:
        """回歸 CodeRabbit：並發執行 run_once 時須由排他鎖序列化避免重複通知；--dry-run 不得建立鎖檔。"""
        lock_path = f"{self.state_file}.lock"
        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            dry_run=True,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        self.assertFalse(os.path.exists(lock_path))

        rn.run_once(
            brain_dir=self.brain,
            anchor_dir=self.anchors,
            state_file=self.state_file,
            now_fn=lambda: self.now,
            notify_fn=lambda t, b: (True, "sent"),
        )
        _write_transcript(
            self.brain,
            "synth-concurrent-001",
            [
                {"type": "PLANNER_RESPONSE", "status": "DONE", "step_index": 1, "content": "ok"},
                {"type": "GENERIC", "status": "ERROR", "step_index": 2, "content": "err"},
            ],
            mtime=self.now - 300,
        )
        calls: list[tuple[str, str]] = []
        calls_lock = threading.Lock()
        barrier = threading.Barrier(2)

        def _slow_notify(title: str, body: str) -> tuple[bool, str]:
            with calls_lock:
                calls.append((title, body))
            return True, "sent"

        results: list[dict[str, object]] = []

        def _worker() -> None:
            barrier.wait()
            res = rn.run_once(
                brain_dir=self.brain,
                anchor_dir=self.anchors,
                state_file=self.state_file,
                now_fn=lambda: self.now,
                notify_fn=_slow_notify,
            )
            with calls_lock:
                results.append(res)

        t1 = threading.Thread(target=_worker)
        t2 = threading.Thread(target=_worker)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sum(int(r["new_alert_count"]) for r in results), 1)


if __name__ == "__main__":
    unittest.main()
