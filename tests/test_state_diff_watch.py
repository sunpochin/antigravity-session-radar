#!/usr/bin/env python3
"""
檔案用途：驗證 radar_watch.py 與 resume_paused.py 的 --since-last 最小化 0o600 狀態快照差異比對及 --watch 唯讀週期巡檢雷達。
設計邊界：100% 使用 tempfile 與合成假資料（example / 合成 CID），絕不讀寫真實家目錄或真實對話紀錄。
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
from typing import List
import unittest
from unittest import mock

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import radar_watch as rw  # noqa: E402
import resume_paused as rp  # noqa: E402


def _make_item(
    cid: str,
    category: str,
    *,
    title: str = "Synthetic Task",
    project_id: str = "proj-alpha",
    project_name: str = "example-alpha",
    workspace_path: str = "/tmp/example/alpha",
    run_state: str = "",
    step_count: int = 4,
    update_epoch: float = 1798280000.0,
    reason: str = "synthetic reason",
    last_user_text: str = "synthetic prompt",
    last_reply_tail: str = "synthetic reply",
) -> rp.SessionAuditItem:
    eff_run_state = run_state or ("RUN_STATE_RUNNING" if category == "RUNNING" else "RUN_STATE_IDLE")
    return rp.SessionAuditItem(
        cid=cid,
        title=title,
        project_id=project_id,
        project_name=project_name,
        workspace_path=workspace_path,
        run_state=eff_run_state,
        category=category,
        reason=reason,
        update_epoch=update_epoch,
        step_count=step_count,
        last_user_text=last_user_text,
        last_reply_tail=last_reply_tail,
    )


class StateDiffAndWatchTests(unittest.TestCase):
    def test_snapshot_persists_strict_six_fields_0o600_and_zero_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = os.path.join(tmp, "anchors", ".radar-state.json")
            os.makedirs(os.path.dirname(state_path), exist_ok=True)
            # 預先建立過寬權限舊檔（0o644），驗證原子覆寫後必定收緊為 0o600 inode
            with open(state_path, "w", encoding="utf-8") as f:
                f.write('{"version":1,"updated_epoch":1,"sessions":[]}\n')
            os.chmod(state_path, 0o644)

            secret_item = _make_item(
                "cid-0001-synthetic",
                "RUNNING",
                title="SECRET_TITLE_SHOULD_NEVER_HIT_DISK",
                project_id="proj-sec-1",
                project_name="SECRET_PROJECT_DISPLAY_NAME",
                workspace_path="/Users/example/secret-workspace-path",
                run_state="RUN_STATE_RUNNING",
                step_count=12,
                update_epoch=1798280123.456,
                reason="SECRET_REASON_TEXT",
                last_user_text="SECRET_USER_PROMPT_BODY",
                last_reply_tail="SECRET_ASSISTANT_REPLY_TAIL",
            )

            prev_umask = os.umask(0)
            try:
                written_path = rw.save_state_snapshot([secret_item], state_file=state_path, now_epoch=1798280200.0)
            finally:
                os.umask(prev_umask)

            self.assertEqual(written_path, os.path.abspath(state_path))
            st = os.lstat(state_path)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)

            # 確認目錄下無任何殘留暫存檔
            leftovers = [name for name in os.listdir(os.path.dirname(state_path)) if name.endswith(".tmp")]
            self.assertEqual(leftovers, [])

            with open(state_path, "r", encoding="utf-8") as f:
                raw_text = f.read()

            for forbidden in (
                "SECRET_TITLE_SHOULD_NEVER_HIT_DISK",
                "SECRET_PROJECT_DISPLAY_NAME",
                "/Users/example/secret-workspace-path",
                "SECRET_REASON_TEXT",
                "SECRET_USER_PROMPT_BODY",
                "SECRET_ASSISTANT_REPLY_TAIL",
            ):
                self.assertNotIn(forbidden, raw_text)

            parsed = json.loads(raw_text)
            self.assertEqual(set(parsed.keys()), {"version", "updated_epoch", "sessions"})
            self.assertEqual(len(parsed["sessions"]), 1)
            rec = parsed["sessions"][0]
            self.assertEqual(
                set(rec.keys()),
                {"cid", "category", "run_state", "step_count", "project_id", "update_epoch"},
            )
            self.assertEqual(rec["cid"], "cid-0001-synthetic")
            self.assertEqual(rec["category"], "RUNNING")
            self.assertEqual(rec["run_state"], "RUN_STATE_RUNNING")
            self.assertEqual(rec["step_count"], 12)
            self.assertEqual(rec["project_id"], "proj-sec-1")
            self.assertEqual(rec["update_epoch"], 1798280123.456)

    def test_since_last_detects_all_required_transitions_and_single_fire_done(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = os.path.join(tmp, ".radar-state.json")
            env = {"AGY_SESSION_RADAR_STATE_FILE": state_path}

            scan1_items = [
                _make_item("1111aaaa-gate", "RUNNING", title="Gate Task", step_count=5, update_epoch=100.0),
                _make_item("2222bbbb-wait", "RUNNING", title="Wait Task", step_count=3, update_epoch=100.0),
                _make_item("3333cccc-intr", "RUNNING", title="Crash Task", step_count=7, update_epoch=100.0),
                _make_item("4444dddd-done", "RUNNING", title="Finish Task", step_count=9, update_epoch=100.0),
                _make_item("5555eeee-arch", "PAUSED_INTERRUPTED", title="Old Task", step_count=2, update_epoch=90.0),
                _make_item("6666ffff-keep", "RUNNING", title="Steady Runner", step_count=4, update_epoch=100.0),
            ]

            # 第 1 次執行：尚無快照 -> 建立基準且 transitions 為空
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch.object(rp, "audit_sessions", return_value=(scan1_items, {"listed": 6, "superseded_skipped": 0})),
            ):
                buf1 = io.StringIO()
                with contextlib.redirect_stdout(buf1):
                    rc1 = rp.main(["--scan", "--since-last", "--json"])
            self.assertEqual(rc1, 0)
            p1 = json.loads(buf1.getvalue())
            self.assertFalse(p1["since_last"]["has_previous"])
            self.assertTrue(p1["since_last"]["snapshot_updated"])
            self.assertEqual(p1["since_last"]["transitions"], [])

            # 第 2 次執行：同時觸發 6 種關鍵轉移，且 6666ffff-keep 僅增加 step_count 不應誤報轉移
            scan2_items = [
                _make_item("1111aaaa-gate", "BLOCKED_GATE", title="Gate Task", step_count=8, update_epoch=200.0),
                _make_item("2222bbbb-wait", "WAITING_USER", title="Wait Task", step_count=6, update_epoch=199.0),
                _make_item("3333cccc-intr", "PAUSED_INTERRUPTED", title="Crash Task", step_count=8, update_epoch=198.0),
                _make_item("4444dddd-done", "DONE", title="Finish Task", step_count=12, update_epoch=197.0),
                _make_item("6666ffff-keep", "RUNNING", title="Steady Runner", step_count=11, update_epoch=205.0),
                _make_item("7777gggg-new1", "RUNNING", title="Fresh Task", step_count=1, update_epoch=210.0),
            ]

            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch.object(rp, "audit_sessions", return_value=(scan2_items, {"listed": 6, "superseded_skipped": 0})),
            ):
                # 先用 --dry-run 預覽 Markdown，確認不寫入磁碟且完整顯示 6 種轉移
                buf_md = io.StringIO()
                with contextlib.redirect_stdout(buf_md):
                    rc_md = rp.main(["--scan", "--since-last", "--dry-run"])
                self.assertEqual(rc_md, 0)
                md_out = buf_md.getvalue()
                for expected_label in (
                    "RUNNING -> BLOCKED_GATE",
                    "RUNNING -> WAITING_USER",
                    "RUNNING -> PAUSED_INTERRUPTED",
                    "RUNNING -> DONE",
                    "`NEW` (`RUNNING`)",
                    "`DISAPPEARED_OR_ARCHIVED` (was `PAUSED_INTERRUPTED`)",
                ):
                    self.assertIn(expected_label, md_out)
                self.assertNotIn("`6666ffff` | **`RUNNING", md_out)

                # 正式執行 --json 並更新快照（由於上方 --dry-run 未改寫快照，此處仍會看到相同 6 筆轉移）
                buf2 = io.StringIO()
                with contextlib.redirect_stdout(buf2):
                    rc2 = rp.main(["--scan", "--since-last", "--json"])
            self.assertEqual(rc2, 0)
            p2 = json.loads(buf2.getvalue())
            sl2 = p2["since_last"]
            self.assertTrue(sl2["has_previous"])
            self.assertTrue(sl2["snapshot_updated"])
            self.assertEqual(sl2["transition_count"], 6)
            ordered_transitions = [t["transition"] for t in sl2["transitions"]]
            self.assertEqual(
                ordered_transitions,
                [
                    "RUNNING -> BLOCKED_GATE",
                    "RUNNING -> WAITING_USER",
                    "RUNNING -> PAUSED_INTERRUPTED",
                    "RUNNING -> DONE",
                    "NEW",
                    "DISAPPEARED_OR_ARCHIVED",
                ],
            )

            # 第 3 次執行狀態不變：RUNNING -> DONE 不得重複觸發，亦不得被誤判為 DISAPPEARED_OR_ARCHIVED
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch.object(rp, "audit_sessions", return_value=(scan2_items, {"listed": 6, "superseded_skipped": 0})),
            ):
                buf3 = io.StringIO()
                with contextlib.redirect_stdout(buf3):
                    rc3 = rp.main(["--scan", "--since-last", "--json"])
            self.assertEqual(rc3, 0)
            p3 = json.loads(buf3.getvalue())
            self.assertEqual(p3["since_last"]["transition_count"], 0)
            self.assertEqual(p3["since_last"]["transitions"], [])

    def test_since_last_dry_run_never_creates_initial_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = os.path.join(tmp, "never-created.json")
            items = [_make_item("aaaa1111-init", "RUNNING")]
            with (
                mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_STATE_FILE": state_path}, clear=False),
                mock.patch.object(rp, "audit_sessions", return_value=(items, {"listed": 1, "superseded_skipped": 0})),
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = rp.main(["--scan", "--since-last", "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            self.assertFalse(os.path.exists(state_path))
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["since_last"]["snapshot_updated"])

    def test_snapshot_security_rejects_symlinks_directories_and_recovers_corrupt_json(self) -> None:
        items = [_make_item("sec-0001", "RUNNING")]
        with tempfile.TemporaryDirectory() as tmp:
            # 1. 惡意符號連結必須 fail-closed，且不得改寫指向目標
            victim = os.path.join(tmp, "victim.txt")
            with open(victim, "w", encoding="utf-8") as vf:
                vf.write("KEEP_SAFE")
            sym_path = os.path.join(tmp, "symlink-state.json")
            os.symlink(victim, sym_path)

            with (
                mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_STATE_FILE": sym_path}, clear=False),
                mock.patch.object(rp, "audit_sessions", return_value=(items, {"listed": 1, "superseded_skipped": 0})),
            ):
                buf_sym = io.StringIO()
                with contextlib.redirect_stdout(buf_sym):
                    rc_sym = rp.main(["--scan", "--since-last", "--json"])
            self.assertEqual(rc_sym, 1)
            self.assertEqual(json.loads(buf_sym.getvalue())["error_code"], "STATE_FILE_ERROR")
            with open(victim, "r", encoding="utf-8") as vf:
                self.assertEqual(vf.read(), "KEEP_SAFE")

            # 2. 目標為目錄時必須 fail-closed
            dir_path = os.path.join(tmp, "dir-as-state.json")
            os.makedirs(dir_path, exist_ok=True)
            with (
                mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_STATE_FILE": dir_path}, clear=False),
                mock.patch.object(rp, "audit_sessions", return_value=(items, {"listed": 1, "superseded_skipped": 0})),
            ):
                buf_dir = io.StringIO()
                with contextlib.redirect_stdout(buf_dir):
                    rc_dir = rp.main(["--scan", "--since-last", "--json"])
            self.assertEqual(rc_dir, 1)
            self.assertEqual(json.loads(buf_dir.getvalue())["error_code"], "STATE_FILE_ERROR")

            # 3. 空白環境變數必須 fail-closed，避免誤寫真實家目錄
            with (
                mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_STATE_FILE": "   "}, clear=False),
                mock.patch.object(rp, "audit_sessions", return_value=(items, {"listed": 1, "superseded_skipped": 0})),
            ):
                buf_ws = io.StringIO()
                with contextlib.redirect_stdout(buf_ws):
                    rc_ws = rp.main(["--scan", "--since-last", "--json"])
            self.assertEqual(rc_ws, 1)
            self.assertEqual(json.loads(buf_ws.getvalue())["error_code"], "STATE_FILE_ERROR")

            # 4. 一般檔案若因斷電損毀 JSON，應標註 corrupt_recovered 並自動修復為 0o600
            corrupt_path = os.path.join(tmp, "corrupt-state.json")
            with open(corrupt_path, "w", encoding="utf-8") as cf:
                cf.write("{truncated-json")
            os.chmod(corrupt_path, 0o644)
            with (
                mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_STATE_FILE": corrupt_path}, clear=False),
                mock.patch.object(rp, "audit_sessions", return_value=(items, {"listed": 1, "superseded_skipped": 0})),
            ):
                buf_cor = io.StringIO()
                with contextlib.redirect_stdout(buf_cor):
                    rc_cor = rp.main(["--scan", "--since-last", "--json"])
            self.assertEqual(rc_cor, 0)
            cor_payload = json.loads(buf_cor.getvalue())
            self.assertTrue(cor_payload["since_last"]["corrupt_recovered"])
            self.assertTrue(cor_payload["since_last"]["snapshot_updated"])
            self.assertEqual(stat.S_IMODE(os.lstat(corrupt_path).st_mode), 0o600)

    def test_cli_argument_validation_rejects_invalid_nonfinite_negative_and_conflicting_flags(self) -> None:
        bad_argvs = [
            ["--watch", "0"],
            ["--watch", "-1"],
            ["--watch", "-0.25"],
            ["--watch", "nan"],
            ["--watch", "inf"],
            ["--watch", "-inf"],
            ["--watch=-nan"],
            ["--watch", "abc"],
            ["--watch", ""],
            ["--watch", "86401"],
            ["--watch", "2", "--max-iterations", "-1"],
            ["--watch", "2", "--max-iterations", "1.5"],
            ["--watch", "2", "--max-iterations", "nan"],
            ["--watch", "2", "--max-iterations", "abc"],
            ["--max-iterations", "3"],
            ["--watch", "2", "--resume"],
            ["--watch", "2", "--archive-superseded"],
            ["--since-last", "--resume"],
            ["--since-last", "--archive-superseded"],
        ]
        for argv in bad_argvs:
            with self.subTest(argv=argv):
                buf_json = io.StringIO()
                with contextlib.redirect_stdout(buf_json):
                    rc_j = rp.main([*argv, "--json"])
                self.assertEqual(rc_j, 2)
                parsed = json.loads(buf_json.getvalue())
                self.assertFalse(parsed["ok"])
                self.assertEqual(parsed["error_code"], "INVALID_ARGS")

                buf_err = io.StringIO()
                with contextlib.redirect_stderr(buf_err):
                    rc_txt = rp.main(list(argv))
                self.assertEqual(rc_txt, 2)
                self.assertIn("INVALID_ARGS", buf_err.getvalue())

    def test_watch_markdown_and_ndjson_streaming_and_readonly_default(self) -> None:
        tick1 = [
            _make_item("aaaa1111-run", "RUNNING", title="Worker A", step_count=2, update_epoch=100.0),
            _make_item("bbbb2222-run", "RUNNING", title="Worker B", step_count=5, update_epoch=100.0),
        ]
        tick2 = [
            _make_item("aaaa1111-run", "RUNNING", title="Worker A", step_count=4, update_epoch=105.0),
            _make_item("bbbb2222-run", "RUNNING", title="Worker B", step_count=6, update_epoch=105.0),
        ]
        tick3 = [
            _make_item("aaaa1111-run", "BLOCKED_GATE", title="Worker A", step_count=7, update_epoch=110.0),
            _make_item("cccc3333-new", "WAITING_USER", title="Worker C", step_count=2, update_epoch=112.0),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            untouched_state = os.path.join(tmp, "untouched.json")
            sleeps_md: List[float] = []
            seq_md = iter(
                [
                    (tick1, {"listed": 2, "superseded_skipped": 0}),
                    (tick2, {"listed": 2, "superseded_skipped": 0}),
                    (tick3, {"listed": 2, "superseded_skipped": 0}),
                ]
            )
            with (
                mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_STATE_FILE": untouched_state}, clear=False),
                mock.patch.object(rp, "audit_sessions", side_effect=lambda **_: next(seq_md)),
                mock.patch("radar_watch.time.sleep", side_effect=sleeps_md.append),
            ):
                buf_md = io.StringIO()
                with contextlib.redirect_stdout(buf_md):
                    rc_md = rp.main(["--watch", "1.5", "--max-iterations", "3"])
            self.assertEqual(rc_md, 0)
            # 3 輪巡檢僅應在輪與輪之間 sleep 2 次，且預設 --watch 不寫入磁碟快照
            self.assertEqual(sleeps_md, [1.5, 1.5])
            self.assertFalse(os.path.exists(untouched_state))
            md_text = buf_md.getvalue()
            self.assertIn("baseline: leaves=2", md_text)
            self.assertIn("heartbeat: no transitions", md_text)
            self.assertIn("**`RUNNING -> BLOCKED_GATE`**", md_text)
            self.assertIn("`NEW` (`WAITING_USER`)", md_text)
            self.assertIn("`DISAPPEARED_OR_ARCHIVED` (was `RUNNING`)", md_text)

            # 驗證 --watch --json 輸出嚴格單行 NDJSON
            seq_json = iter(
                [
                    (tick1, {"listed": 2, "superseded_skipped": 0}),
                    (tick2, {"listed": 2, "superseded_skipped": 0}),
                    (tick3, {"listed": 2, "superseded_skipped": 0}),
                ]
            )
            with (
                mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_STATE_FILE": untouched_state}, clear=False),
                mock.patch.object(rp, "audit_sessions", side_effect=lambda **_: next(seq_json)),
                mock.patch("radar_watch.time.sleep", side_effect=lambda _: None),
            ):
                buf_nd = io.StringIO()
                with contextlib.redirect_stdout(buf_nd):
                    rc_nd = rp.main(["--watch", "0.5", "--max-iterations", "3", "--json"])
            self.assertEqual(rc_nd, 0)
            lines = buf_nd.getvalue().splitlines()
            self.assertEqual(len(lines), 3)
            objs = [json.loads(line) for line in lines]
            self.assertEqual([o["event"] for o in objs], ["heartbeat", "heartbeat", "transitions"])
            self.assertFalse(objs[0]["has_previous"])
            self.assertTrue(objs[1]["has_previous"])
            self.assertEqual(objs[2]["transition_count"], 3)
            self.assertEqual(
                [t["transition"] for t in objs[2]["transitions"]],
                ["RUNNING -> BLOCKED_GATE", "NEW", "DISAPPEARED_OR_ARCHIVED"],
            )

            # 驗證 --watch --since-last 會從既有磁碟快照銜接第 1 輪轉移並原子更新快照
            persisted_state = os.path.join(tmp, "persisted-watch.json")
            rw.save_state_snapshot(tick1, state_file=persisted_state, now_epoch=95.0)
            with (
                mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_STATE_FILE": persisted_state}, clear=False),
                mock.patch.object(rp, "audit_sessions", return_value=(tick3, {"listed": 2, "superseded_skipped": 0})),
                mock.patch("radar_watch.time.sleep", side_effect=lambda _: None),
            ):
                buf_wsl = io.StringIO()
                with contextlib.redirect_stdout(buf_wsl):
                    rc_wsl = rp.main(["--watch", "1", "--since-last", "--max-iterations", "1", "--json"])
            self.assertEqual(rc_wsl, 0)
            wsl_obj = json.loads(buf_wsl.getvalue().strip())
            self.assertTrue(wsl_obj["has_previous"])
            self.assertTrue(wsl_obj["snapshot_updated"])
            self.assertEqual(wsl_obj["transition_count"], 3)
            reloaded = rw.load_state_snapshot(state_file=persisted_state)
            self.assertEqual(set(reloaded.records.keys()), {"aaaa1111-run", "cccc3333-new"})

    def test_watch_handles_keyboard_interrupt_cleanly_with_exit_code_zero(self) -> None:
        sample = [_make_item("intr-0001", "RUNNING")]

        def _interrupt_on_second_sleep(_sec: float) -> None:
            _interrupt_on_second_sleep.calls += 1  # type: ignore[attr-defined]
            if _interrupt_on_second_sleep.calls >= 2:  # type: ignore[attr-defined]
                raise KeyboardInterrupt()

        _interrupt_on_second_sleep.calls = 0  # type: ignore[attr-defined]
        with (
            mock.patch.object(rp, "audit_sessions", return_value=(sample, {"listed": 1, "superseded_skipped": 0})),
            mock.patch("radar_watch.time.sleep", side_effect=_interrupt_on_second_sleep),
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                # 明確測試預設 --max-iterations 0（持續執行直到 SIGINT）
                rc = rp.main(["--watch", "1", "--max-iterations", "0", "--json"])
        self.assertEqual(rc, 0)
        emitted_lines = buf.getvalue().splitlines()
        self.assertEqual(len(emitted_lines), 2)
        for line in emitted_lines:
            self.assertTrue(json.loads(line)["ok"])

        # 掃描中途收到 KeyboardInterrupt 亦須乾淨回傳 0
        with mock.patch.object(rp, "audit_sessions", side_effect=KeyboardInterrupt()):
            buf_mid = io.StringIO()
            with contextlib.redirect_stdout(buf_mid):
                rc_mid = rp.main(["--watch", "1"])
        self.assertEqual(rc_mid, 0)

    def test_watch_rpc_error_mobile_cap_and_markdown_sanitization(self) -> None:
        # 1. Watch 期間遇到 LoopbackRpcError 須輸出單行 JSON 並回傳 exit code 3
        with mock.patch.object(
            rp,
            "audit_sessions",
            side_effect=rp.LoopbackRpcError("SERVICE_OFFLINE", "synthetic offline"),
        ):
            buf_err = io.StringIO()
            with contextlib.redirect_stdout(buf_err):
                rc_err = rp.main(["--watch", "1", "--max-iterations", "1", "--json"])
        self.assertEqual(rc_err, 3)
        err_lines = buf_err.getvalue().splitlines()
        self.assertEqual(len(err_lines), 1)
        self.assertEqual(json.loads(err_lines[0])["error_code"], "SERVICE_OFFLINE")

        # 2. --scan --mobile --since-last 與 --watch --mobile 即使面對 20 筆惡意標題轉移仍須 <= 15 行
        with tempfile.TemporaryDirectory() as tmp:
            state_path = os.path.join(tmp, ".radar-state.json")
            before = [_make_item(f"m-{i:04d}-aaaa", "RUNNING", title=f"Evil|Title]\nLine2\\ {i}") for i in range(20)]
            after = [_make_item(f"m-{i:04d}-aaaa", "BLOCKED_GATE", title=f"Evil|Title]\nLine2\\ {i}") for i in range(20)]

            with (
                mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_STATE_FILE": state_path}, clear=False),
                mock.patch.object(rp, "audit_sessions", side_effect=[(before, {"listed": 20, "superseded_skipped": 0}), (after, {"listed": 20, "superseded_skipped": 0})]),
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(rp.main(["--scan", "--mobile", "--since-last"]), 0)
                buf_mob = io.StringIO()
                with contextlib.redirect_stdout(buf_mob):
                    self.assertEqual(rp.main(["--scan", "--mobile", "--since-last"]), 0)
            mob_lines = buf_mob.getvalue().splitlines()
            self.assertLessEqual(len(mob_lines), 15)
            self.assertIn("Δ20", mob_lines[0])

            # 檢查一般 Markdown 表格轉移輸出不會被換行或直線字元劈裂
            diff_rep = rw.compute_state_diff(
                rw.LoadedSnapshot(records=rw.build_snapshot_records(before[:1]), updated_epoch=10.0, has_previous=True),
                after[:1],
                now_epoch=20.0,
            )
            table_md = rw.format_since_last_markdown(diff_rep)
            self.assertEqual(len(table_md.splitlines()), 4)
            self.assertIn("Evil\\|Title) Line2\\\\ 0", table_md)

            # --watch --mobile 單輪轉移超過上限時亦折疊維持 <= 15 行
            with (
                mock.patch.object(rp, "audit_sessions", side_effect=[(before, {"listed": 20, "superseded_skipped": 0}), (after, {"listed": 20, "superseded_skipped": 0})]),
                mock.patch("radar_watch.time.sleep", side_effect=lambda _: None),
            ):
                buf_wm = io.StringIO()
                with contextlib.redirect_stdout(buf_wm):
                    self.assertEqual(rp.main(["--watch", "1", "--mobile", "--max-iterations", "2"]), 0)
            # 第 1 輪 baseline 1 行 + 第 2 輪 <= 15 行 -> 總行數 <= 16
            self.assertLessEqual(len(buf_wm.getvalue().splitlines()), 16)

    def test_standalone_install_copies_radar_watch_module(self) -> None:
        install_sh = os.path.join(REPO_ROOT, "scripts", "install.sh")
        with tempfile.TemporaryDirectory() as fake_home:
            proc = subprocess.run(
                ["/bin/sh", install_sh, "--standalone"],
                env={**os.environ, "HOME": fake_home},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            installed_watch = os.path.join(
                fake_home,
                ".gemini",
                "config",
                "skills",
                "resume-paused",
                "scripts",
                "radar_watch.py",
            )
            self.assertTrue(os.path.isfile(installed_watch))
            self.assertTrue(os.access(installed_watch, os.X_OK))

            # 實際以獨立子程序呼叫安裝後的 resume_paused.py，驗證真實 sys.argv 與跨模組匯入
            installed_main = os.path.join(
                fake_home,
                ".gemini",
                "config",
                "skills",
                "resume-paused",
                "scripts",
                "resume_paused.py",
            )
            bad_proc = subprocess.run(
                [sys.executable, installed_main, "--watch", "-inf", "--json"],
                env={**os.environ, "HOME": fake_home},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_proc.returncode, 2)
            self.assertEqual(json.loads(bad_proc.stdout)["error_code"], "INVALID_ARGS")

        # 驗證 normalize_watch_argv 不會誤改 --prompt 參數值或 -- 後方的位置參數
        self.assertEqual(
            rw.normalize_watch_argv(["--resume", "--prompt", "--watch", "-1"]),
            ["--resume", "--prompt", "--watch", "-1"],
        )
        self.assertEqual(
            rw.normalize_watch_argv(["--scan", "--", "--watch", "-1"]),
            ["--scan", "--", "--watch", "-1"],
        )

    def test_oversized_snapshot_fails_closed_without_replacing_existing_baseline(self) -> None:
        # 縮小上限與合成筆數即可驗證相同 fail-closed 行為，避免每次序列化 9,000 筆拖慢測試套件
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(rw, "MAX_SNAPSHOT_BYTES", 2048):
            # 1. 尚無任何快照與父目錄時，超大序列化快照須直接拋錯且不建立目錄或殘留檔案
            fresh_dir = os.path.join(tmp, "never-created-dir")
            fresh_state = os.path.join(fresh_dir, ".radar-state.json")
            oversized_items = [
                _make_item(
                    f"00000000-1111-4222-8333-{idx:012d}",
                    "RUNNING",
                    project_id=f"aaaaaaaa-bbbb-4ccc-8ddd-{idx:012d}",
                    step_count=idx % 20,
                    update_epoch=1798280000.0 + idx,
                )
                for idx in range(20)
            ]
            with self.assertRaises(rw.SnapshotStateError):
                rw.save_state_snapshot(oversized_items, state_file=fresh_state, now_epoch=100.0)
            self.assertFalse(os.path.exists(fresh_dir))

            # 2. 已有合法基準快照時，超大 --limit 掃描必須 fail-closed 並完整保留原基準，讓後續正常掃描可無縫銜接
            state_path = os.path.join(tmp, "baseline.json")
            baseline_items = [_make_item("base-0001-keep", "RUNNING", step_count=3, update_epoch=100.0)]
            rw.save_state_snapshot(baseline_items, state_file=state_path, now_epoch=100.0)
            with open(state_path, "rb") as bf:
                original_bytes = bf.read()
            self.assertLessEqual(len(original_bytes), rw.MAX_SNAPSHOT_BYTES)

            env = {"AGY_SESSION_RADAR_STATE_FILE": state_path}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch.object(
                    rp,
                    "audit_sessions",
                    return_value=(oversized_items, {"listed": len(oversized_items), "superseded_skipped": 0}),
                ),
            ):
                buf_over = io.StringIO()
                with contextlib.redirect_stdout(buf_over):
                    rc_over = rp.main(["--scan", "--since-last", "--json"])
                self.assertEqual(rc_over, 1)
                err_over = json.loads(buf_over.getvalue())
                self.assertFalse(err_over["ok"])
                self.assertEqual(err_over["error_code"], "STATE_FILE_ERROR")

                buf_watch_over = io.StringIO()
                with (
                    mock.patch("radar_watch.time.sleep", side_effect=lambda _: None),
                    contextlib.redirect_stdout(buf_watch_over),
                ):
                    rc_watch_over = rp.main(["--watch", "1", "--since-last", "--max-iterations", "1", "--json"])
                self.assertEqual(rc_watch_over, 1)
                watch_err = json.loads(buf_watch_over.getvalue().strip())
                self.assertFalse(watch_err["ok"])
                self.assertEqual(watch_err["error_code"], "STATE_FILE_ERROR")

            with open(state_path, "rb") as bf:
                self.assertEqual(bf.read(), original_bytes)
            self.assertEqual(stat.S_IMODE(os.lstat(state_path).st_mode), 0o600)
            leftovers = [name for name in os.listdir(tmp) if name.endswith(".tmp")]
            self.assertEqual(leftovers, [])

            # 3. 縮回正常掃描範圍後，無須人工刪檔即可直接讀取原基準並偵測 RUNNING -> DONE 轉移
            resumed_normal = [_make_item("base-0001-keep", "DONE", step_count=8, update_epoch=250.0)]
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch.object(rp, "audit_sessions", return_value=(resumed_normal, {"listed": 1, "superseded_skipped": 0})),
            ):
                buf_next = io.StringIO()
                with contextlib.redirect_stdout(buf_next):
                    rc_next = rp.main(["--scan", "--since-last", "--json"])
            self.assertEqual(rc_next, 0)
            next_payload = json.loads(buf_next.getvalue())
            self.assertTrue(next_payload["since_last"]["has_previous"])
            self.assertEqual(
                [t["transition"] for t in next_payload["since_last"]["transitions"]],
                ["RUNNING -> DONE"],
            )

    def test_watch_export_svg_includes_running_subagent_worktree_conflicts_per_tick(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            shared_ws = os.path.join(tmp, "shared-worktree")
            brain_dir = os.path.join(tmp, ".gemini", "antigravity", "brain")
            os.makedirs(shared_ws, exist_ok=True)
            os.makedirs(brain_dir, exist_ok=True)

            # 建立真實 paused 父對話逐字稿，走完整未 mock 的 audit_sessions 路徑驗證子代理衝突標註
            parent_cid = "parent-paused-01"
            child_cid = "sub-running-01"
            parent_logs = os.path.join(brain_dir, parent_cid, ".system_generated", "logs")
            os.makedirs(parent_logs, exist_ok=True)
            with open(os.path.join(parent_logs, "transcript.jsonl"), "w", encoding="utf-8") as tf:
                tf.write(
                    json.dumps(
                        {
                            "type": "user",
                            "timestamp": "2026-12-29T00:00:00Z",
                            "content": "implement feature in shared worktree",
                        }
                    )
                    + "\n"
                )

            now_iso = "2026-12-29T01:00:00Z"
            tick1_convs = [
                {
                    "id": parent_cid,
                    "metadata": {"projectId": "proj-shared", "createTime": now_iso},
                    "annotations": {"title": "Paused Parent Work"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": now_iso, "stepCount": 4},
                },
                {
                    "id": child_cid,
                    "metadata": {"parentConversationId": parent_cid, "createTime": now_iso},
                    "annotations": {"title": "Running Child Subagent"},
                    "state": {"runState": "RUN_STATE_RUNNING", "updateTime": now_iso, "stepCount": 2},
                },
            ]
            tick2_convs = [
                tick1_convs[0],
                {
                    **tick1_convs[1],
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": now_iso, "stepCount": 5},
                },
            ]

            scan_svg = os.path.join(tmp, "scan-fleet.svg")
            watch_svg = os.path.join(tmp, "watch-fleet.svg")
            fake_now = rp.parse_iso_epoch(now_iso) + 60.0

            with (
                mock.patch.dict(os.environ, {"HOME": tmp, "ANTIGRAVITY_CONVERSATION_ID": ""}, clear=False),
                mock.patch.object(rp, "load_projects_map", return_value={"proj-shared": ("demo-shared", shared_ws)}),
                mock.patch("resume_paused.time.time", return_value=fake_now),
            ):
                # 對照組：一般 --scan --export-svg 顯示 Worktree Conflicts 與 CONFLICT:sub-runn 徽章
                with (
                    mock.patch.object(rp, "list_recent_conversations", return_value=tick1_convs),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(rp.main(["--scan", "--export-svg", scan_svg, "--json"]), 0)
                with open(scan_svg, "r", encoding="utf-8") as sf:
                    scan_svg_text = sf.read()
                self.assertIn("Worktree Conflicts", scan_svg_text)
                self.assertIn("CONFLICT:sub-runn", scan_svg_text)

                # 實驗組：--watch --export-svg 第 1 輪呈現一致的 CONFLICT:sub-runn，第 2 輪子代理結束後自動清除不殘留
                tick1_snapshots: List[str] = []
                conv_batches = iter([tick1_convs, tick2_convs])

                def _capture_between_ticks(_sec: float) -> None:
                    with open(watch_svg, "r", encoding="utf-8") as wf:
                        tick1_snapshots.append(wf.read())

                with (
                    mock.patch.object(rp, "list_recent_conversations", side_effect=lambda _lim: next(conv_batches)),
                    mock.patch("radar_watch.time.sleep", side_effect=_capture_between_ticks),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(
                        rp.main(["--watch", "0.5", "--max-iterations", "2", "--export-svg", watch_svg, "--json"]),
                        0,
                    )

                self.assertEqual(len(tick1_snapshots), 1)
                self.assertIn("Worktree Conflicts", tick1_snapshots[0])
                self.assertIn("CONFLICT:sub-runn", tick1_snapshots[0])

                with open(watch_svg, "r", encoding="utf-8") as wf:
                    tick2_svg_text = wf.read()
                self.assertNotIn("CONFLICT:sub-runn", tick2_svg_text)


if __name__ == "__main__":
    unittest.main()
