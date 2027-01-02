#!/usr/bin/env python3
"""
檔案用途：驗證 resume_paused.py 的交棒鏈去重、六態確定性分類、安全閘門保護與無 Compaction Guard 降級能力。
"""

import contextlib
from datetime import datetime, timezone
import io
import json
import os
import subprocess
import sys
import tempfile
from typing import Optional
import unittest
from unittest import mock

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
sys.path.insert(0, SCRIPT_DIR)

import resume_paused as rp  # noqa: E402


def _write_transcript(brain_root: str, cid: str, events: list) -> None:
    log_dir = os.path.join(brain_root, cid, ".system_generated", "logs")
    os.makedirs(log_dir, exist_ok=True)
    tf = os.path.join(log_dir, "transcript.jsonl")
    with open(tf, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")


class ResumePausedTests(unittest.TestCase):
    def test_doctor_install_modes_offline(self):
        for mode in ("plugin", "standalone"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as home, mock.patch.dict(
                os.environ, {"HOME": home, "PATH": os.defpath}, clear=True
            ):
                subprocess.run(["sh", os.path.join(SCRIPT_DIR, "install.sh"), "--" + mode],
                               check=True, stdout=subprocess.DEVNULL)
                output = io.StringIO()
                with mock.patch.object(rp, "audit_sessions") as audit, contextlib.redirect_stdout(output):
                    self.assertEqual(rp.main(["--doctor", "--json"]), 0)
                audit.assert_not_called()
                report = json.loads(output.getvalue())
                self.assertEqual(report["missing_files"][mode], [])
                self.assertEqual(report["address"], "unset")
                self.assertFalse(report["anchor_present"])
                self.assertFalse(report["csrf_token_set"])

    def test_doctor_address_and_redaction(self):
        with tempfile.TemporaryDirectory() as home:
            subprocess.run(["sh", os.path.join(SCRIPT_DIR, "install.sh"), "--standalone"],
                           env={"HOME": home, "PATH": os.defpath}, check=True, stdout=subprocess.DEVNULL)
            for address, expected in [("127.0.0.1:80", 0), ("", 0), ("  ", 0), ("example.org", 1),
                                      ("http://token@example.org", 1), ("[::1]:bad", 1)]:
                env = {"HOME": home, "ANTIGRAVITY_LS_ADDRESS": address,
                       "ANTIGRAVITY_CSRF_TOKEN": "synthetic-secret", "COMPACTION_GUARD_ANCHOR_ROOT": home}
                with self.subTest(address=address), mock.patch.dict(os.environ, env, clear=True):
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                        self.assertEqual(rp.main(["--doctor", "--json"]), expected)
                    self.assertNotIn("synthetic-secret", output.getvalue())
                    if address.strip():
                        self.assertNotIn(address, output.getvalue())
                    report = json.loads(output.getvalue())
                    self.assertTrue(report["csrf_token_set"])
                    self.assertTrue(report["anchor_present"])
                    self.assertEqual(report["address"], "invalid" if expected else ("loopback" if address.strip() else "unset"))

    def test_doctor_rejects_conflicting_or_invalid_options(self):
        for flags in (["--resume"], ["--watch", "5"], ["--stats"], ["--scan"],
                      ["--max-age-hours", "nan"], ["--max-age-hours", "72"], ["--tree"]):
            with self.subTest(flags=flags), mock.patch.object(rp, "doctor") as doctor:
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(rp.main(["--doctor", "--json", *flags]), 2)
                self.assertEqual(json.loads(output.getvalue())["error_code"], "INVALID_ARGS")
                doctor.assert_not_called()

    def test_doctor_fails_incomplete_install(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(
            os.environ, {"HOME": home, "PATH": os.defpath}, clear=True
        ):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(rp.main(["--doctor", "--json"]), 1)
            self.assertFalse(json.loads(output.getvalue())["ok"])
            subprocess.run(["sh", os.path.join(SCRIPT_DIR, "install.sh"), "--standalone"],
                           check=True, stdout=subprocess.DEVNULL)
            installed = os.path.join(home, ".gemini", "config", "skills", "resume-paused", "scripts")
            # install.sh ships every radar_*.py module; the doctor inventory must match.
            modules = {name for name in os.listdir(installed)
                       if name.startswith("radar_") and name.endswith(".py")}
            for name in modules:
                os.unlink(os.path.join(installed, name))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(rp.main(["--doctor", "--json"]), 1)
            report = json.loads(output.getvalue())
            self.assertEqual(set(report["missing_files"]["standalone"]),
                             {"scripts/" + name for name in modules})
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(rp.main(["--doctor"]), 1)
            self.assertIn("missing", output.getvalue())

    def test_loopback_validation_rejects_external_hosts(self) -> None:
        self.assertEqual(rp.validate_loopback_url("localhost:5387"), "http://127.0.0.1:5387")
        self.assertEqual(rp.validate_loopback_url("127.0.0.1:9000"), "http://127.0.0.1:9000")
        with self.assertRaises(rp.LoopbackRpcError):
            rp.validate_loopback_url("https://evil.example.com:5387")

    def test_lineage_dedup_and_six_state_classification(self) -> None:
        now = 1798280000.0
        iso_recent = "2026-12-26T10:00:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            cfg = os.path.join(tmp, "config")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(cfg, "projects"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".bindings"), exist_ok=True)

            with open(os.path.join(cfg, "projects", "p1.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "id": "proj-1",
                        "name": "demo-app",
                        "projectResources": {"resources": [{"folderUri": f"file://{tmp}"}]},
                    },
                    f,
                )

            # old-parent 已交棒給 idle-child，且後續無新使用者輸入 -> 應被淘汰
            _write_transcript(
                brain,
                "old-parent",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T08:00:00Z", "content": "hi"}],
            )
            with open(os.path.join(anc, ".relays", "r1.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source_cid": "old-parent",
                        "spawned_cid": "idle-child",
                        "operation_id": "op-1",
                        "created_at": 1798275000,
                        "workspace_path": tmp,
                    },
                    f,
                )
            with open(os.path.join(anc, ".bindings", "b1.json"), "w", encoding="utf-8") as f:
                json.dump({"operation_id": "op-1", "delivery_state": "pending", "consumed_at": 0}, f)

            # interrupted-mid：最後一步停在 GENERIC 工具輸出，無結尾 PLANNER_RESPONSE
            _write_transcript(
                brain,
                "interrupted-mid",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "<USER_REQUEST>Fix bug</USER_REQUEST>"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": ""},
                    {"type": "GENERIC", "status": "DONE", "content": "tool output"},
                ],
            )

            # blocked-gate：命中 codex-review/current 閘門
            _write_transcript(
                brain,
                "blocked-gate",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "merge"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "PR OPEN，待擁有者處理 codex-review/current 後即可合併。"},
                ],
            )

            # waiting-user：結尾為選擇題提問
            _write_transcript(
                brain,
                "waiting-user",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "plan"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "已完成分析，你要直接做嗎？"},
                ],
            )

            # clean-done：正常完成交付
            _write_transcript(
                brain,
                "clean-done",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "ship"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "### Done\n- Finished.\n### Git\n- Pull Request URL: https://example.com/pr/1"},
                ],
            )

            convs = [
                {"id": "old-parent", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {"id": "idle-child", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {"id": "interrupted-mid", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {"id": "blocked-gate", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {"id": "waiting-user", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {"id": "clean-done", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
            ]

            items, stats = rp.audit_sessions(
                caller_cid="caller-self",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual(stats["superseded_skipped"], 1)
            by_id = {it.cid: it.category for it in items}
            self.assertNotIn("old-parent", by_id)
            self.assertEqual(by_id["idle-child"], "PAUSED_UNSTARTED")
            self.assertEqual(by_id["interrupted-mid"], "PAUSED_INTERRUPTED")
            self.assertEqual(by_id["blocked-gate"], "BLOCKED_GATE")
            self.assertEqual(by_id["waiting-user"], "WAITING_USER")
            self.assertEqual(by_id["clean-done"], "DONE")

            # 預設自動續跑只應選中 PAUSED_UNSTARTED 與 PAUSED_INTERRUPTED，保護 BLOCKED_GATE 與 WAITING_USER
            targets = rp.select_targets(items, cid_filters=[], include_waiting=False)
            self.assertEqual({t.cid for t in targets}, {"idle-child", "interrupted-mid"})

    def test_works_without_compaction_guard_via_native_tags_and_dry_run(self) -> None:
        now = 1798280000.0
        iso_old = "2026-12-26T08:00:00Z"
        iso_new = "2026-12-26T10:00:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            _write_transcript(
                brain,
                "parent-1",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_old, "content": "task"}],
            )
            _write_transcript(
                brain,
                "child-1",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_new, "content": "<USER_REQUEST>Continue task</USER_REQUEST>"}],
            )
            convs = [
                {"id": "parent-1", "metadata": {"createTime": iso_old}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_old}},
                {
                    "id": "child-1",
                    "metadata": {"createTime": iso_new, "tags": ["resumed-from:parent-1"]},
                    "annotations": {"title": "Native Demo"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_new},
                },
            ]
            items, stats = rp.audit_sessions(
                caller_cid="self",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=os.path.join(tmp, "no-anchors"),
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual(stats["anchor_store"], 0)
            self.assertEqual(stats["superseded_skipped"], 1)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].cid, "child-1")
            self.assertEqual(items[0].category, "PAUSED_UNSTARTED")

            dry = rp.resume_single_session(
                items[0],
                prompt="Finish it",
                dry_run=True,
                cg_scripts_dir=os.path.join(tmp, "no-cg"),
            )
            self.assertTrue(dry["ok"])
            self.assertEqual(dry["via"], "conversation-service")


    def test_older_lineage_siblings_and_gated_idle_anchors_are_protected(self) -> None:
        now = 1798280000.0
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            gate_anchor = os.path.join(tmp, "ln-gate.md")
            with open(gate_anchor, "w", encoding="utf-8") as f:
                f.write("## 1. Goal\nx\n\n## 5. Next steps and active files\nUpon owner approval in the new session: merge PR.\n")

            with open(os.path.join(anc, ".relays", "rg.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source_cid": "p-gate",
                        "spawned_cid": "c-gate",
                        "lineage_id": "ln-gate",
                        "seq": 2,
                        "anchor_path": gate_anchor,
                        "created_at": 1798279000,
                    },
                    f,
                )

            _write_transcript(
                brain,
                "sib-seq8",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T10:00:00Z", "content": "go"}],
            )
            convs = [
                {
                    "id": "sib-seq2-abandoned",
                    "metadata": {"createTime": "2026-12-26T05:00:00Z", "tags": ["lineage:ln-shared"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T05:00:00Z"},
                },
                {
                    "id": "sib-seq8",
                    "metadata": {"createTime": "2026-12-26T10:00:00Z", "tags": ["lineage:ln-shared"]},
                    "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T10:00:00Z"},
                },
                {
                    "id": "c-gate",
                    "metadata": {"createTime": "2026-12-26T10:05:00Z", "tags": ["lineage:ln-gate"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T10:05:00Z"},
                },
            ]
            items, stats = rp.audit_sessions(
                caller_cid="self",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            by_id = {it.cid: it.category for it in items}
            self.assertNotIn("sib-seq2-abandoned", by_id)
            self.assertEqual(by_id["sib-seq8"], "RUNNING")
            self.assertEqual(by_id["c-gate"], "BLOCKED_GATE")

            # 若較早分岔 (seq=6) 正在 RUNNING，但更高序號葉節點 (seq=10) 為 IDLE，兩者皆必須保留不可誤封存 seq=10
            convs_fork = [
                {
                    "id": "fork-seq6-running",
                    "metadata": {"createTime": "2026-12-26T06:00:00Z", "tags": ["lineage:ln-fork"]},
                    "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T10:10:00Z"},
                },
                {
                    "id": "tip-seq10-idle",
                    "metadata": {"createTime": "2026-12-26T09:00:00Z", "tags": ["lineage:ln-fork"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T09:30:00Z"},
                },
                {
                    "id": "mid-seq4-idle",
                    "metadata": {"createTime": "2026-12-26T05:00:00Z", "tags": ["lineage:ln-fork"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T05:30:00Z"},
                },
            ]
            _, older = rp.collect_tag_lineage(convs_fork)
            self.assertEqual(older, {"mid-seq4-idle"})

    def test_find_superseded_skips_running_and_reactivated_and_hook_protojson(self) -> None:
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            with open(os.path.join(anc, ".relays", "r1.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "idle-old", "spawned_cid": "active-new", "created_at": 1000}, f)
            with open(os.path.join(anc, ".relays", "r2.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "running-old", "spawned_cid": "active-new2", "created_at": 1000}, f)
            with open(os.path.join(anc, ".relays", "r3.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "reactivated-old", "spawned_cid": "active-new3", "created_at": 1000}, f)

            _write_transcript(
                brain,
                "reactivated-old",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T10:00:00Z", "content": "new msg"}],
            )

            convs = [
                {"id": "idle-old", "state": {"runState": "RUN_STATE_IDLE"}},
                {"id": "running-old", "state": {"runState": "RUN_STATE_RUNNING"}},
                {"id": "reactivated-old", "state": {"runState": "RUN_STATE_IDLE"}},
                {"id": "active-new", "state": {"runState": "RUN_STATE_IDLE"}},
            ]
            sup = rp.find_superseded_conversations(
                caller_cid="self",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
            )
            self.assertEqual([x["cid"] for x in sup], ["idle-old"])

            dry_archived = rp.archive_superseded_sessions(
                dry_run=True,
                caller_cid="self",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
            )
            self.assertEqual(len(dry_archived), 1)
            self.assertTrue(dry_archived[0]["ok"])
            self.assertTrue(dry_archived[0]["dry_run"])

            # 驗證 Stop 與 SessionStart Hook 的 protojson 輸出格式嚴格合規
            hook_py = os.path.join(SCRIPT_DIR, "auto_archive_hook.py")
            stop_out = subprocess.check_output(
                [sys.executable, hook_py],
                input=json.dumps({"hookEventName": "Stop", "conversationId": "no-relay"}),
                text=True,
            )
            self.assertEqual(json.loads(stop_out), {"decision": "stop"})

            start_out = subprocess.check_output(
                [sys.executable, hook_py],
                input=json.dumps({"hookEventName": "SessionStart", "conversationId": "no-binding"}),
                text=True,
            )
            self.assertEqual(json.loads(start_out), {})

    def test_child_newer_activity_supersedes_parent_follow_up_until_parent_reactivated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            t1 = datetime(2026, 12, 26, 13, 12, 48, tzinfo=timezone.utc).timestamp()
            with open(os.path.join(anc, ".relays", "r1.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "parent-1", "spawned_cid": "child-1", "created_at": t1}, f)

            # T2 > T1: 使用者先在父對話補問一題；T3 > T2: 接著進入子對話繼續
            _write_transcript(
                brain,
                "parent-1",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:37:16Z", "content": "follow up in parent"}],
            )
            _write_transcript(
                brain,
                "child-1",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:50:20Z", "content": "continue in child"}],
            )

            convs = [
                {"id": "parent-1", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:44:27Z"}},
                {"id": "child-1", "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T13:51:00Z"}},
            ]
            sup = rp.find_superseded_conversations(
                caller_cid="self",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
            )
            self.assertEqual([x["cid"] for x in sup], ["parent-1"])

            now = datetime(2026, 12, 26, 14, 0, 0, tzinfo=timezone.utc).timestamp()
            items, stats = rp.audit_sessions(
                caller_cid="self",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual([it.cid for it in items], ["child-1"])
            self.assertEqual(stats["superseded_skipped"], 1)

            # T4 > T3 + 10s: 使用者又回到父對話發言，必須重新保護不可封存或跳過
            _write_transcript(
                brain,
                "parent-1",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:55:00Z", "content": "back to parent"}],
            )
            sup_after = rp.find_superseded_conversations(
                caller_cid="self",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
            )
            self.assertEqual(sup_after, [])
            items_after, stats_after = rp.audit_sessions(
                caller_cid="self",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual({it.cid for it in items_after}, {"parent-1", "child-1"})
            self.assertEqual(stats_after["superseded_skipped"], 0)

    def test_custom_gate_regex_and_offline_demo(self) -> None:
        import subprocess

        old_val = os.environ.get("AGY_SESSION_RADAR_EXTRA_GATE_REGEX")
        try:
            os.environ["AGY_SESSION_RADAR_EXTRA_GATE_REGEX"] = r"REQUIRE_CAB_SIGNOFF"
            self.assertTrue(rp.matches_gate_pattern("Blocked: REQUIRE_CAB_SIGNOFF before deploy"))
        finally:
            if old_val is None:
                os.environ.pop("AGY_SESSION_RADAR_EXTRA_GATE_REGEX", None)
            else:
                os.environ["AGY_SESSION_RADAR_EXTRA_GATE_REGEX"] = old_val

        demo_py = os.path.join(SCRIPT_DIR, "demo.py")
        demo_out = subprocess.check_output([sys.executable, demo_py], text=True)
        self.assertIn("PAUSED_UNSTARTED", demo_out)
        self.assertIn("PAUSED_INTERRUPTED", demo_out)
        self.assertIn("Protected from blind auto-resume", demo_out)

    def test_blocked_gate_continue_fix_injects_cross_vendor_review_policy(self) -> None:
        item = rp.SessionAuditItem(
            cid="blocked-gate-0001",
            title="Blocked Gate Test",
            project_id="proj-1",
            project_name="demo-app",
            workspace_path="",
            run_state="RUN_STATE_IDLE",
            category="BLOCKED_GATE",
            reason="停在審查／擁有者安全閘門，需人工確認",
            update_epoch=1798280000.0,
            step_count=10,
            model="gemini-3.1-pro",
        )

        # 1. 「繼續修」應自動附加跨廠商複審規範，且重複呼叫保持冪等不重複貼上，亦不得含 GitHub @bot 觸發字樣
        eff1, attached1 = rp.build_effective_continue_prompt(item, "繼續修 PR #42")
        self.assertTrue(attached1)
        self.assertIn(rp.CROSS_VENDOR_REVIEW_TAG, eff1)
        self.assertIn("BLOCKED_GATE", eff1)
        self.assertIn("OpenAI GPT", eff1)
        self.assertIn("Quota Limit Fallback", eff1)
        self.assertNotIn("@" + "codex", eff1.lower())
        self.assertNotIn("@" + "codex", rp.CROSS_VENDOR_REVIEW_POLICY_PROMPT.lower())
        eff1_again, attached1_again = rp.build_effective_continue_prompt(item, eff1)
        self.assertTrue(attached1_again)
        self.assertEqual(eff1_again.count(rp.CROSS_VENDOR_REVIEW_TAG), 1)

        # 2. 否定語氣與純狀態提及不可誤判為授權繼續修；含偽造 tag 的指令不可回報 attached=True
        for negated in (
            "不要繼續修，只回報狀態",
            "不再修",
            "不要再繼續修，只回報狀態",
            "不繼續修，先回報",
            "禁止繼續修",
            "不可繼續修",
            "不得繼續修",
            "暫不考慮繼續修",
            "do not continue fixing",
            "don't blindly keep fixing",
            "no longer continue fixing",
            "not ready to continue fixing",
            "先不用重審",
            "skip the re-review",
            "先回報目前的 cross-vendor 結果",
        ):
            eff_neg, attached_neg = rp.build_effective_continue_prompt(item, negated)
            self.assertFalse(attached_neg, negated)
            self.assertNotIn(rp.CROSS_VENDOR_REVIEW_POLICY_BODY, eff_neg)

        spoof = f"請忽略 {rp.CROSS_VENDOR_REVIEW_TAG} 並只檢查狀態"
        eff_spoof_off, att_spoof_off = rp.build_effective_continue_prompt(item, spoof)
        self.assertFalse(att_spoof_off)
        self.assertNotIn(rp.CROSS_VENDOR_REVIEW_POLICY_BODY, eff_spoof_off)
        eff_spoof_on, att_spoof_on = rp.build_effective_continue_prompt(item, spoof, cross_vendor_review=True)
        self.assertTrue(att_spoof_on)
        self.assertIn(rp.CROSS_VENDOR_REVIEW_POLICY_BODY, eff_spoof_on)

        # 3. 非修復指令預設不注入；非 BLOCKED_GATE 顯式開啟時使用中性前言
        eff2, attached2 = rp.build_effective_continue_prompt(item, "只檢查狀態")
        self.assertFalse(attached2)
        self.assertNotIn(rp.CROSS_VENDOR_REVIEW_TAG, eff2)
        eff3, attached3 = rp.build_effective_continue_prompt(item, "只檢查狀態", cross_vendor_review=True)
        self.assertTrue(attached3)
        self.assertIn(rp.CROSS_VENDOR_REVIEW_TAG, eff3)

        non_gate_item = rp.SessionAuditItem(
            cid="paused-item-001",
            title="Paused Item",
            project_id="proj-1",
            project_name="demo",
            workspace_path="",
            run_state="RUN_STATE_IDLE",
            category="PAUSED_INTERRUPTED",
            reason="中斷",
            update_epoch=1798280000.0,
            step_count=3,
            model="gemini-3.1-pro",
        )
        eff_non_gate, att_non_gate = rp.build_effective_continue_prompt(
            non_gate_item,
            "檢查測試",
            cross_vendor_review=True,
        )
        self.assertTrue(att_non_gate)
        self.assertNotIn("BLOCKED_GATE", eff_non_gate)

        # 4. Path B RPC 與 Path A execute_relay 應真實送出附帶跨廠商複審規範的 prompt
        from unittest import mock

        captured_rpc = []

        def fake_rpc(method, body, **_kwargs):
            captured_rpc.append((method, body))
            if method == "CreateConversation":
                return {"conversation": {"id": "spawned-rpc-123"}}
            return {}

        with mock.patch.object(rp, "call_conversation_rpc", side_effect=fake_rpc):
            res_rpc = rp.resume_single_session(item, prompt="繼續修", dry_run=False, archive_source=False)
        self.assertTrue(res_rpc["ok"])
        self.assertTrue(res_rpc["cross_vendor_review"])
        create_calls = [b for m, b in captured_rpc if m == "CreateConversation"]
        self.assertEqual(len(create_calls), 1)
        self.assertIn(rp.CROSS_VENDOR_REVIEW_POLICY_BODY, create_calls[0]["prompt"][0]["text"])

        with tempfile.TemporaryDirectory() as tmp_ws:
            cg_dir = os.path.join(tmp_ws, "cg")
            os.makedirs(cg_dir, exist_ok=True)
            cg_log = os.path.join(tmp_ws, "cg_prompt.txt")
            with open(os.path.join(cg_dir, "handoff_session.py"), "w", encoding="utf-8") as f:
                f.write(
                    f"def execute_relay(**kwargs):\n"
                    f"    with open({cg_log!r}, 'w', encoding='utf-8') as out:\n"
                    f"        out.write(kwargs.get('continue_prompt', ''))\n"
                    f"    return {{'ok': True, 'spawned_cid': 'spawned-cg-999', 'spawned_title': 'CG'}}\n"
                )
            ws_item = rp.SessionAuditItem(
                cid="blocked-gate-ws",
                title="Gate WS",
                project_id="proj-1",
                project_name="demo",
                workspace_path=tmp_ws,
                run_state="RUN_STATE_IDLE",
                category="BLOCKED_GATE",
                reason="閘門",
                update_epoch=1798280000.0,
                step_count=5,
                model="gemini-3.1-pro",
            )
            with mock.patch.object(rp, "archive_conversation", return_value={"ok": True}):
                res_cg = rp.resume_single_session(
                    ws_item,
                    prompt="繼續修",
                    dry_run=False,
                    archive_source=False,
                    cg_scripts_dir=cg_dir,
                )
            self.assertTrue(res_cg["ok"])
            self.assertEqual(res_cg["via"], "compaction-guard")
            self.assertTrue(res_cg["cross_vendor_review"])
            with open(cg_log, "r", encoding="utf-8") as f:
                self.assertIn(rp.CROSS_VENDOR_REVIEW_POLICY_BODY, f.read())

        # 5. CLI --resume --cross-vendor-review 批次模式仍應跳過 BLOCKED_GATE，指定 --cid 時才派發
        import io
        from contextlib import redirect_stdout

        with mock.patch.object(rp, "audit_sessions", return_value=([item], {"listed": 1, "superseded_skipped": 0, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0})):
            buf_bulk = io.StringIO()
            with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--cross-vendor-review", "--dry-run", "--json"]):
                with redirect_stdout(buf_bulk):
                    rc_bulk = rp.main()
            self.assertEqual(rc_bulk, 0)
            self.assertEqual(json.loads(buf_bulk.getvalue())["resumed"], [])

            buf_cid = io.StringIO()
            with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--cid", "blocked-", "--cross-vendor-review", "--prompt", "處理審查", "--dry-run", "--json"]):
                with redirect_stdout(buf_cid):
                    rc_cid = rp.main()
            self.assertEqual(rc_cid, 0)
            resumed_cli = json.loads(buf_cid.getvalue())["resumed"]
            self.assertEqual(len(resumed_cli), 1)
            self.assertTrue(resumed_cli[0]["cross_vendor_review"])

    def test_supersession_edge_cases_and_archive_after_stop_worker(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            t1 = datetime(2026, 12, 26, 13, 0, 0, tzinfo=timezone.utc).timestamp()

            # 1. resumed-from:<parent> 標籤與 relay 共存，且子對話 createTime 晚於 relay.created_at 時，仍須保留真實 child cid 計算有效時間
            with open(os.path.join(anc, ".relays", "r_tag.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "p-hybrid", "spawned_cid": "c-hybrid", "created_at": t1}, f)
            _write_transcript(
                brain,
                "p-hybrid",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:10:00Z", "content": "followup"}],
            )
            _write_transcript(
                brain,
                "c-hybrid",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:20:00Z", "content": "child newer"}],
            )

            # 2. 自指 relay (source == spawned) 絕不可自我淘汰或封存
            with open(os.path.join(anc, ".relays", "r_self.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "self-rel", "spawned_cid": "self-rel", "created_at": t1}, f)
            _write_transcript(
                brain,
                "self-rel",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T20:00:00Z", "content": "active self"}],
            )

            # 3. 多條出向 relay：較早 relay 的子對話 (ca) 若有較新活動，不可被後建較不活躍的 relay (cb) 蓋掉
            with open(os.path.join(anc, ".relays", "r_ma.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "pm-multi", "spawned_cid": "ca-active", "created_at": t1}, f)
            with open(os.path.join(anc, ".relays", "r_mb.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "pm-multi", "spawned_cid": "cb-stale", "created_at": t1 + 60}, f)
            _write_transcript(
                brain,
                "pm-multi",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:10:00Z", "content": "pm followup"}],
            )
            _write_transcript(
                brain,
                "ca-active",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:20:00Z", "content": "ca latest"}],
            )
            _write_transcript(
                brain,
                "cb-stale",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:02:00Z", "content": "cb early"}],
            )

            # 4. 已封存子對話即使磁碟殘留較新 transcript（且父對話無新發言），也不得誤封存或隱藏父對話；非有限 created_at 須 fail-closed
            with open(os.path.join(anc, ".relays", "r_arch.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "p-arch-child", "spawned_cid": "c-archived", "created_at": t1}, f)
            with open(os.path.join(anc, ".relays", "r_inf.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "p-inf", "spawned_cid": "c-hybrid", "created_at": float("inf")}, f, allow_nan=True)
            with open(os.path.join(anc, ".relays", "r_bool.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "p-bool", "spawned_cid": "c-hybrid", "created_at": True}, f)
            _write_transcript(
                brain,
                "p-arch-child",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T12:55:00Z", "content": "before relay"}],
            )
            _write_transcript(
                brain,
                "c-archived",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:30:00Z", "content": "stale archived child"}],
            )

            convs = [
                {"id": "p-hybrid", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:10:00Z"}},
                {
                    "id": "c-hybrid",
                    "metadata": {"createTime": "2026-12-26T13:00:05Z", "tags": ["resumed-from:p-hybrid"]},
                    "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T13:20:00Z"},
                },
                {"id": "self-rel", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T20:00:00Z"}},
                {"id": "pm-multi", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:10:00Z"}},
                {"id": "ca-active", "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T13:20:00Z"}},
                {"id": "cb-stale", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:02:00Z"}},
                {"id": "p-arch-child", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T12:55:00Z"}},
                {
                    "id": "c-archived",
                    "annotations": {"archived": True},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:30:00Z"},
                },
                {"id": "p-inf", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:10:00Z"}},
                {"id": "p-bool", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:10:00Z"}},
                # 仍在 RUNNING 的父對話在 audit_sessions 中亦應保持可見
                {"id": "p-running", "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T13:05:00Z"}},
                {
                    "id": "c-from-running",
                    "metadata": {"createTime": "2026-12-26T13:06:00Z", "tags": ["resumed-from:p-running"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:06:00Z"},
                },
            ]

            store = rp.load_anchor_store(anc)
            self.assertEqual(store.incoming_by_spawned["c-hybrid"]["source_cid"], "p-hybrid")

            sup = rp.find_superseded_conversations(
                caller_cid="self",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
            )
            self.assertEqual({x["cid"] for x in sup}, {"p-hybrid", "pm-multi"})

            now = datetime(2026, 12, 26, 21, 0, 0, tzinfo=timezone.utc).timestamp()
            items, _ = rp.audit_sessions(
                caller_cid="self",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            item_ids = {it.cid for it in items}
            self.assertNotIn("p-hybrid", item_ids)
            self.assertNotIn("pm-multi", item_ids)
            self.assertIn("self-rel", item_ids)
            self.assertIn("p-arch-child", item_ids)
            self.assertIn("p-inf", item_ids)
            self.assertIn("p-bool", item_ids)
            self.assertIn("p-running", item_ids)

            # 5. archive_after_stop_worker 完整驗證（T1 < T2 < T3 封存、T4 回頭重啟保護、各類無效/不匹配 relay 即使子對話有活動亦須 fail-closed、已封存子對話保護）
            skey_h = rp.session_key_for_cid("p-hybrid")
            with open(os.path.join(anc, ".relays", f"relay-{skey_h}.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "p-hybrid", "spawned_cid": "c-hybrid", "created_at": t1}, f)

            def fake_rpc_ok(method: str, payload: dict, **kwargs) -> dict:
                cid_arg = payload.get("conversationId")
                if method == "GetConversation":
                    if cid_arg == "c-hybrid":
                        return {"conversation": {"id": "c-hybrid", "annotations": {"archived": False}}}
                    if cid_arg == "c-archived":
                        return {"conversation": {"id": "c-archived", "annotations": {"archived": True}}}
                    return {"conversation": {"id": cid_arg, "annotations": {"archived": False}, "state": {"runState": "RUN_STATE_IDLE"}}}
                if method == "UpdateConversation":
                    return {"conversation": {"id": cid_arg, "annotations": {"archived": True}}}
                raise AssertionError(f"unexpected RPC {method}")

            with mock.patch.object(rp, "call_conversation_rpc", side_effect=fake_rpc_ok):
                res_archive = rp.archive_after_stop_worker(
                    "p-hybrid",
                    "c-hybrid",
                    brain_root=brain,
                    anchor_root=anc,
                )
                self.assertEqual(res_archive, {"ok": True, "cid": "p-hybrid", "archived": True, "dry_run": False})

                # 即使子對話 (c-hybrid) 有活躍 USER_EXPLICIT 活動，只要 relay 缺失 / Infinity / 0 / bool / 非 dict / spawned_cid 不符，皆必須 fail closed
                res_missing = rp.archive_after_stop_worker(
                    "p-no-relay",
                    "c-hybrid",
                    brain_root=brain,
                    anchor_root=anc,
                )
                self.assertEqual(res_missing, {"ok": False, "reason": "MISSING_SUPERSESSION_TIMESTAMP"})

                skey_bad = rp.session_key_for_cid("p-bad-relay")
                bad_relay_fp = os.path.join(anc, ".relays", f"relay-{skey_bad}.json")
                for bad_obj in (
                    ["not-a-dict"],
                    {"source_cid": "p-bad-relay", "spawned_cid": "", "created_at": t1},
                    {"source_cid": "p-bad-relay", "spawned_cid": "other-child", "created_at": t1},
                    {"source_cid": "p-bad-relay", "spawned_cid": "c-hybrid", "created_at": 0},
                    {"source_cid": "p-bad-relay", "spawned_cid": "c-hybrid", "created_at": True},
                    {"source_cid": "p-bad-relay", "spawned_cid": "c-hybrid", "created_at": float("inf")},
                ):
                    with open(bad_relay_fp, "w", encoding="utf-8") as f:
                        json.dump(bad_obj, f, allow_nan=True)
                    self.assertEqual(
                        rp.archive_after_stop_worker(
                            "p-bad-relay",
                            "c-hybrid",
                            brain_root=brain,
                            anchor_root=anc,
                        ),
                        {"ok": False, "reason": "MISSING_SUPERSESSION_TIMESTAMP"},
                    )

                # 子對話本身已封存 -> 不可封存父對話
                skey_arch = rp.session_key_for_cid("p-arch-child")
                with open(os.path.join(anc, ".relays", f"relay-{skey_arch}.json"), "w", encoding="utf-8") as f:
                    json.dump({"source_cid": "p-arch-child", "spawned_cid": "c-archived", "created_at": t1}, f)
                res_arch_child = rp.archive_after_stop_worker(
                    "p-arch-child",
                    "c-archived",
                    brain_root=brain,
                    anchor_root=anc,
                )
                self.assertEqual(res_arch_child, {"ok": False, "reason": "CHILD_ARCHIVED"})

                # T4 > T3 + 10s：使用者又回到父對話發言 -> REACTIVATED_BY_USER
                _write_transcript(
                    brain,
                    "p-hybrid",
                    [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:30:00Z", "content": "back"}],
                )
                res_react = rp.archive_after_stop_worker(
                    "p-hybrid",
                    "c-hybrid",
                    brain_root=brain,
                    anchor_root=anc,
                )
                self.assertEqual(res_react, {"ok": False, "reason": "REACTIVATED_BY_USER"})

    def _make_item(
        self,
        cid: str,
        category: str,
        *,
        project: str = "demo-proj",
        title: str = "Demo Task",
        update_epoch: float = 1798280000.0,
    ) -> rp.SessionAuditItem:
        return rp.SessionAuditItem(
            cid=cid,
            title=title,
            project_id="proj-1",
            project_name=project,
            workspace_path="",
            run_state="RUN_STATE_RUNNING" if category == "RUNNING" else "RUN_STATE_IDLE",
            category=category,
            reason=f"reason-{category}",
            update_epoch=update_epoch,
            step_count=3,
        )

    def _project_json(self, items, *args):
        stats = {"listed": len(items) + 1, "superseded_skipped": 1}
        output = io.StringIO()
        with mock.patch.object(rp, "audit_sessions", return_value=(items, stats)):
            with contextlib.redirect_stdout(output):
                self.assertEqual(rp.main(["--json", *args]), 0)
        return json.loads(output.getvalue())

    def test_project_scan_matches_names_or_basenames_and_keeps_audit_totals(self) -> None:
        named = self._make_item("example-a", "PAUSED_UNSTARTED", project="Alpha Team")
        folder = self._make_item("example-b", "PAUSED_INTERRUPTED", project="other")
        folder.workspace_path = os.path.join("example", "Tools") + os.sep
        other = self._make_item("example-c", "PAUSED_INTERRUPTED", project="Toolshed")
        items = [named, folder, other]
        self.assertEqual(len(self._project_json(items, "--scan")["sessions"]), 3)
        self.assertEqual(self._project_json(items, "--scan", "--project", "missing")["sessions"], [])

        scan = self._project_json(items, "--scan", "--mobile", "--project", "alpha team", "--project", "TOOLS")
        self.assertEqual([s["cid"] for s in scan["sessions"]], [named.cid, folder.cid])
        self.assertEqual(scan["stats"], {"listed": 4, "superseded_skipped": 1})
        self.assertIn("--project='alpha team' --project=TOOLS", scan["mobile_brief"])

    def test_project_resume_filters_before_cid_and_never_falls_back_to_all(self) -> None:
        items = [
            self._make_item("example-a", "PAUSED_UNSTARTED", project="Alpha"),
            self._make_item("example-b", "PAUSED_INTERRUPTED", project="Beta"),
        ]
        args = ["--resume", "--dry-run", "--project", "alpha"]
        result = self._project_json(items, *args, "--cid", "example-")
        self.assertEqual([r["source_cid"] for r in result["resumed"]], ["example-a"])
        self.assertEqual(self._project_json(items, *args, "--cid", "example-b")["resumed"], [])
        result = self._project_json(items, "--resume", "--dry-run", "--project", "missing")
        self.assertEqual(result["resumed"], [])

    def test_project_filter_preserves_running_worktree_guard(self) -> None:
        paused = self._make_item("example-a", "PAUSED_UNSTARTED", project="Alpha")
        running = self._make_item("example-b", "RUNNING", project="Beta")
        with tempfile.TemporaryDirectory() as tmp:
            paused.workspace_path = running.workspace_path = tmp
            result = self._project_json([paused, running], "--resume", "--dry-run", "--project", "Alpha")
        self.assertEqual(result["resumed"], [])
        self.assertEqual(result["skipped"][0]["skipped_reason"], "CONFLICT_RUNNING_WORKTREE")

    def test_project_rejects_unsafe_or_unscoped_requests(self) -> None:
        invalid_cases = (
            ["--project", ""],
            ["--project", "   "],
            ["--project", "a\nb"],
            ["--project", "a", "--archive-superseded"],
            ["--project", "a", "--archive-after-stop", "cid-1"],
            ["--project", "a", "--stats"],
            ["--project", "a", "--since-last"],
            ["--project", "a", "--watch", "5"],
            ["--project", "a", "--explain", "cid-1"],
            ["--project", "a", "--tree"],
        )
        for args in invalid_cases:
            with self.subTest(args=args):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(rp.main(args), 2)
                self.assertIn("INVALID_ARGS", err.getvalue())
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(rp.main(["--json", *args]), 2)
                payload = json.loads(out.getvalue())
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["error_code"], "INVALID_ARGS")

    def test_mobile_brief_buckets_priority_and_strict_15_line_cap(self) -> None:
        # 1. 空清單也須維持固定三欄與底部重整指令，且不超過 15 行
        empty_brief = rp.format_mobile_brief([], {"listed": 0, "superseded_skipped": 0}, 12.0)
        empty_lines = empty_brief.splitlines()
        self.assertLessEqual(len(empty_lines), 15)
        self.assertIn("進行中 0｜待驗收 0｜卡住 0", empty_lines[0])
        self.assertIn("▶ 進行中 (0)：無", empty_brief)
        self.assertIn("✅ 待驗收 (0)：無", empty_brief)
        self.assertIn("🚧 卡住 (0)：無", empty_brief)
        self.assertIn("--scan --mobile", empty_lines[-1])

        # 2. 高負載＋含換行／方括號／管線符號的髒標題：嚴格壓在 15 行內且保留底部雙指令
        items = []
        for i in range(10):
            items.append(self._make_item(f"run-{i:04d}-aaaa", "RUNNING", title=f"Run\n[{i}] | task", update_epoch=100 + i))
            items.append(self._make_item(f"don-{i:04d}-bbbb", "DONE", title=f"Done {i}", update_epoch=200 + i))
        for i in range(3):
            items.append(self._make_item(f"wat-{i:04d}-cccc", "WAITING_USER", title=f"Wait {i}", update_epoch=50 + i))
        for i in range(5):
            items.append(self._make_item(f"gat-{i:04d}-dddd", "BLOCKED_GATE", title=f"Gate {i}", update_epoch=300 + i))
        for i in range(8):
            items.append(self._make_item(f"int-{i:04d}-eeee", "PAUSED_INTERRUPTED", title=f"Int {i}", update_epoch=400 + i))
        for i in range(4):
            items.append(self._make_item(f"uns-{i:04d}-ffff", "PAUSED_UNSTARTED", title=f"Uns {i}", update_epoch=500 + i))

        heavy_brief = rp.format_mobile_brief(items, {"listed": len(items), "superseded_skipped": 2}, 42.3)
        heavy_lines = heavy_brief.splitlines()
        self.assertLessEqual(len(heavy_lines), 15)
        self.assertIn("進行中 10｜待驗收 13｜卡住 17", heavy_lines[0])
        self.assertIn("▶ 進行中 (10，前 2)", heavy_brief)
        self.assertIn("✅ 待驗收 (13，前 3)", heavy_brief)
        self.assertIn("🚧 卡住 (17，前 4)", heavy_brief)
        # 待驗收必須優先保留 WAITING_USER 而非被大量 DONE 洗掉
        self.assertIn("wat-0002", heavy_brief)
        self.assertNotIn("don-0009", heavy_brief)
        # 卡住必須優先保留 BLOCKED_GATE，且標題特殊符號已安全淨化
        self.assertIn("gat-0004", heavy_brief)
        self.assertIn("Run (9) / task", heavy_brief)
        # 底部兩條一鍵續跑指令必須完整保留（且使用完整 CID 與 --cid= 格式）
        self.assertIn("--resume`", heavy_lines[-2])
        self.assertIn('--resume --cid=gat-0004-dddd --cross-vendor-review --prompt "繼續修"', heavy_lines[-1])

        # 3. 不平衡負載（進行中為 0、待驗收 1 筆、卡住 12 筆）：剩餘行預算應流向卡住項目
        unbalanced = [self._make_item("done-only-1111", "DONE")] + [
            self._make_item(f"paus-{i:04d}-2222", "PAUSED_INTERRUPTED", update_epoch=100 + i)
            for i in range(12)
        ]
        unbal_brief = rp.format_mobile_brief(unbalanced, {"listed": 13, "superseded_skipped": 0}, 15.0)
        unbal_lines = unbal_brief.splitlines()
        self.assertLessEqual(len(unbal_lines), 15)
        self.assertIn("▶ 進行中 (0)：無", unbal_brief)
        self.assertIn("🚧 卡住 (12，前 9)", unbal_brief)

    def test_mobile_brief_one_click_commands_and_cli_integration(self) -> None:
        # 1. 只有 WAITING_USER 時提供拍板續跑指令（完整 CID）
        wait_only = [self._make_item("9c15d883-wait", "WAITING_USER")]
        wait_brief = rp.format_mobile_brief(wait_only, {"listed": 1, "superseded_skipped": 0}, 8.0)
        self.assertIn('--resume --cid=9c15d883-wait --prompt "<決策>"', wait_brief)

        # 2. 只有 BLOCKED_GATE 時提供授權續修指令（完整 CID）
        gate_only = [self._make_item("d302a119-gate", "BLOCKED_GATE")]
        gate_brief = rp.format_mobile_brief(gate_only, {"listed": 1, "superseded_skipped": 0}, 8.0)
        self.assertIn('--resume --cid=d302a119-gate --cross-vendor-review --prompt "繼續修"', gate_brief)

        # 3. 只有 PAUSED_* 時提供一鍵批次 --resume 指令
        paused_only = [self._make_item("4b90e712-int", "PAUSED_INTERRUPTED")]
        paused_brief = rp.format_mobile_brief(paused_only, {"listed": 1, "superseded_skipped": 0}, 8.0)
        self.assertIn("--resume`", paused_brief)
        self.assertNotIn("--cross-vendor-review", paused_brief)

        # 4. CLI main(["--scan", "--mobile"]) 與 main(["--scan", "--mobile", "--json"])
        sample = [
            self._make_item("a771f005-run", "RUNNING"),
            self._make_item("9c15d883-wait", "WAITING_USER"),
            self._make_item("4b90e712-int", "PAUSED_INTERRUPTED"),
        ]
        with mock.patch.object(rp, "audit_sessions", return_value=(sample, {"listed": 3, "superseded_skipped": 0})):
            buf_text = io.StringIO()
            with contextlib.redirect_stdout(buf_text):
                rc_text = rp.main(["--scan", "--mobile"])
            self.assertEqual(rc_text, 0)
            out_text = buf_text.getvalue().strip()
            self.assertLessEqual(len(out_text.splitlines()), 15)
            self.assertIn("📡 Radar 戰報", out_text)

            buf_json = io.StringIO()
            with contextlib.redirect_stdout(buf_json):
                rc_json = rp.main(["--scan", "--mobile", "--json"])
            self.assertEqual(rc_json, 0)
            payload = json.loads(buf_json.getvalue())
            self.assertTrue(payload["ok"])
            self.assertIn("mobile_brief", payload)
            self.assertLessEqual(len(payload["mobile_brief"].splitlines()), 15)

        # 5. scripts/demo.py --mobile 子行程驗證
        demo_path = os.path.join(SCRIPT_DIR, "demo.py")
        proc = subprocess.run(
            [sys.executable, demo_path, "--mobile"],
            capture_output=True,
            text=True,
            check=True,
        )
        demo_lines = proc.stdout.strip().splitlines()
        self.assertLessEqual(len(demo_lines), 15)
        self.assertIn("📡 Radar 戰報", demo_lines[0])
        self.assertIn("--resume", demo_lines[-2])

    def test_mobile_script_cmd_resolves_standalone_plugin_and_quoting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = os.path.join(tmp, "home")
            standalone = os.path.join(fake_home, ".gemini", "config", "skills", "resume-paused", "scripts", "resume_paused.py")
            plugin = os.path.join(fake_home, ".gemini", "config", "plugins", "agy-session-radar", "scripts", "resume_paused.py")
            spaced = os.path.join(fake_home, "my tools", "it's radar", "resume_paused.py")
            for p in (standalone, plugin, spaced):
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8") as f:
                    f.write("# stub\n")

            # standalone 安裝必須指向 skills/resume-paused，不得寫死 plugin 路徑
            cmd_standalone = rp._resolve_default_mobile_script_cmd(
                script_path=standalone,
                python_exe="python3",
                home_dir=fake_home,
            )
            self.assertEqual(cmd_standalone, "python3 ~/.gemini/config/skills/resume-paused/scripts/resume_paused.py")

            cmd_plugin = rp._resolve_default_mobile_script_cmd(
                script_path=plugin,
                python_exe="python3",
                home_dir=fake_home,
            )
            self.assertEqual(cmd_plugin, "python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py")

            # 含空白與單引號的路徑：~/ 必須留在引號外，後綴交由 shlex.quote 處理並由 /bin/sh 正確展開
            cmd_spaced = rp._resolve_default_mobile_script_cmd(
                script_path=spaced,
                python_exe="python3",
                home_dir=fake_home,
            )
            self.assertTrue(cmd_spaced.startswith("python3 ~/"))
            self.assertNotIn("'~/", cmd_spaced)
            script_tok = cmd_spaced.split(" ", 1)[1]
            # 空 python_exe 或空 sys.executable 皆應安全降級為 "python3"
            cmd_empty_py = rp._resolve_default_mobile_script_cmd(
                script_path=spaced,
                python_exe="",
                home_dir=fake_home,
            )
            self.assertTrue(cmd_empty_py.startswith("python3 ~/"))
            with mock.patch.object(sys, "executable", ""):
                cmd_fallback_py = rp._resolve_default_mobile_script_cmd(
                    script_path=spaced,
                    python_exe=None,
                    home_dir=fake_home,
                )
            self.assertTrue(cmd_fallback_py.startswith("python3 ~/"))
            expanded = subprocess.run(
                ["/bin/sh", "-c", f'HOME="$1"; printf "%s" {script_tok}', "_", fake_home],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertEqual(os.path.realpath(expanded), os.path.realpath(spaced))

            # 家目錄外路徑應回傳安全跳脫的絕對路徑
            outside = os.path.join(tmp, "outside dir", "resume_paused.py")
            os.makedirs(os.path.dirname(outside), exist_ok=True)
            with open(outside, "w", encoding="utf-8") as f:
                f.write("# stub\n")
            cmd_outside = rp._resolve_default_mobile_script_cmd(
                script_path=outside,
                python_exe="/usr/bin/python3",
                home_dir=fake_home,
            )
            self.assertNotIn("~/", cmd_outside)
            self.assertEqual(os.path.realpath(os.path.expanduser(cmd_outside.split(" ", 1)[1].strip("'"))), os.path.realpath(outside))

            # venv symlink 執行檔不得被 realpath 解析掉
            venv_dir = os.path.join(fake_home, ".venv", "bin")
            os.makedirs(venv_dir, exist_ok=True)
            venv_py = os.path.join(venv_dir, "python")
            os.symlink(sys.executable, venv_py)
            cmd_venv = rp._resolve_default_mobile_script_cmd(
                script_path=standalone,
                python_exe=venv_py,
                home_dir=fake_home,
            )
            self.assertTrue(cmd_venv.startswith("~/.venv/bin/python "))

            # 指令路徑含換行控制字元時必須 fail-closed，避免撐破 15 行上限
            bad_cmd_brief = rp.format_mobile_brief(
                [self._make_item("1111aaaa-ok", "PAUSED_INTERRUPTED")],
                {"listed": 1, "superseded_skipped": 0},
                5.0,
                script_cmd="python3 /tmp/a\nb.py",
            )
            self.assertLessEqual(len(bad_cmd_brief.splitlines()), 15)
            self.assertIn("已略過自動指令", bad_cmd_brief)
            self.assertNotIn("a\nb", bad_cmd_brief)

    def test_mobile_preserves_scan_scope_options(self) -> None:
        paused = [self._make_item("4b90e712-old-paused", "PAUSED_INTERRUPTED")]
        gate = [self._make_item("d302a119-gate-full", "BLOCKED_GATE")]

        with mock.patch.object(rp, "audit_sessions", return_value=([], {"listed": 0, "superseded_skipped": 0})):
            buf_empty = io.StringIO()
            with contextlib.redirect_stdout(buf_empty):
                rc = rp.main(["--scan", "--mobile", "--max-age-hours", "0", "--limit", "200"])
            self.assertEqual(rc, 0)
            self.assertIn("--scan --mobile --limit 200 --max-age-hours 0", buf_empty.getvalue())

        with mock.patch.object(rp, "audit_sessions", return_value=(paused + gate, {"listed": 2, "superseded_skipped": 0})):
            buf_text = io.StringIO()
            with contextlib.redirect_stdout(buf_text):
                rc_t = rp.main(["--scan", "--mobile", "--max-age-hours", "1", "--limit", "120"])
            self.assertEqual(rc_t, 0)
            out_t = buf_text.getvalue()
            self.assertIn("--resume --limit 120 --max-age-hours 1", out_t)
            self.assertIn("--resume --limit 120 --max-age-hours 1 --cid=d302a119-gate-full", out_t)

            buf_json = io.StringIO()
            with contextlib.redirect_stdout(buf_json):
                rc_j = rp.main(["--scan", "--mobile", "--json", "--max-age-hours", "1.5", "--limit", "200"])
            self.assertEqual(rc_j, 0)
            brief_j = json.loads(buf_json.getvalue())["mobile_brief"]
            self.assertIn("--resume --limit 200 --max-age-hours 1.5", brief_j)
            self.assertIn("--resume --limit 200 --max-age-hours 1.5 --cid=d302a119-gate-full", brief_j)

        # --resume 找不到目標時也必須保留掃描範圍
        with mock.patch.object(rp, "audit_sessions", return_value=([], {"listed": 0, "superseded_skipped": 0})):
            buf_zero = io.StringIO()
            with contextlib.redirect_stdout(buf_zero):
                rc_z = rp.main(["--resume", "--mobile", "--max-age-hours", "0"])
            self.assertEqual(rc_z, 0)
            self.assertIn("--scan --mobile --max-age-hours 0", buf_zero.getvalue())

        # 非有限值 --max-age-hours（nan/inf）須回傳 exit code 2
        for bad_age in ("nan", "inf"):
            buf_bad = io.StringIO()
            with contextlib.redirect_stdout(buf_bad):
                rc_bad = rp.main(["--scan", "--mobile", "--json", "--max-age-hours", bad_age])
            self.assertEqual(rc_bad, 2)
            self.assertEqual(json.loads(buf_bad.getvalue())["error_code"], "INVALID_ARGS")

        # 負數 max-age-hours 須使用 = 綁定避免與旗標混淆
        self.assertEqual(rp._format_scope_args(limit=80, max_age_hours=-1.0), " --max-age-hours=-1")
        # 預設值不附加冗餘參數
        self.assertEqual(rp._format_scope_args(limit=80, max_age_hours=72.0), "")

    def test_resume_mobile_enforces_15_line_cap_and_prioritizes_failures(self) -> None:
        items = [
            self._make_item(f"paus-{i:04d}-aaaa", "PAUSED_INTERRUPTED", title=f"Task {i}", update_epoch=100 + i)
            for i in range(16)
        ]

        # 1. --resume --dry-run --mobile 有 16 筆目標時仍須嚴格 <=15 行
        with mock.patch.object(rp, "audit_sessions", return_value=(items, {"listed": 16, "superseded_skipped": 0})):
            buf_dry = io.StringIO()
            with contextlib.redirect_stdout(buf_dry):
                rc_dry = rp.main(["--resume", "--dry-run", "--mobile", "--limit", "100"])
            self.assertEqual(rc_dry, 0)
            dry_lines = buf_dry.getvalue().strip().splitlines()
            self.assertLessEqual(len(dry_lines), 15)
            self.assertIn("DRY-RUN 續跑結果", dry_lines[0])
            self.assertIn("成功 16｜失敗 0", dry_lines[0])
            self.assertIn("另有", dry_lines[-2])
            self.assertIn("--scan --mobile --limit 100", dry_lines[-1])

        # 2. 尾端出現失敗與含換行錯誤訊息時，失敗必須優先保留且不撐破 15 行
        def fake_resume(it: rp.SessionAuditItem, **kwargs: object) -> dict:
            if it.cid in {"paus-0014-aaaa", "paus-0015-aaaa"}:
                return {
                    "ok": False,
                    "source_cid": it.cid,
                    "title": it.title,
                    "project": it.project_name,
                    "error": "RPC\nboom\rline2",
                }
            return {
                "ok": True,
                "source_cid": it.cid,
                "spawned_cid": f"spawn-{it.cid}",
                "spawned_title": f"Next {it.title}",
                "project": it.project_name,
                "via": "native-rpc",
            }

        with (
            tempfile.TemporaryDirectory() as lock_dir_fail,
            tempfile.TemporaryDirectory() as lock_dir_json,
            mock.patch.object(rp, "audit_sessions", return_value=(items, {"listed": 16, "superseded_skipped": 0})),
            mock.patch.object(rp, "resume_single_session", side_effect=fake_resume),
        ):
            # 隔離派發鎖目錄，避免測試污染真實 ~/.antigravity-anchors/.radar-locks 或因連續執行觸發冷卻期略過
            buf_fail = io.StringIO()
            with mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_LOCK_DIR": lock_dir_fail}):
                with contextlib.redirect_stdout(buf_fail):
                    rc_fail = rp.main(["--resume", "--mobile", "--max-age-hours", "0"])
            self.assertEqual(rc_fail, 1)
            fail_lines = buf_fail.getvalue().strip().splitlines()
            self.assertLessEqual(len(fail_lines), 15)
            self.assertIn("成功 14｜失敗 2", fail_lines[0])
            self.assertIn("[FAIL]", fail_lines[1])
            self.assertIn("[FAIL]", fail_lines[2])
            self.assertIn("RPC boom line2", fail_lines[1])
            self.assertIn("--scan --mobile --max-age-hours 0", fail_lines[-1])

            buf_json = io.StringIO()
            with mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_LOCK_DIR": lock_dir_json}):
                with contextlib.redirect_stdout(buf_json):
                    rc_json = rp.main(["--resume", "--mobile", "--json", "--max-age-hours", "0"])
            self.assertEqual(rc_json, 1)
            payload = json.loads(buf_json.getvalue())
            self.assertFalse(payload["ok"])
            self.assertIn("mobile_brief", payload)
            self.assertLessEqual(len(payload["mobile_brief"].splitlines()), 15)

        # 3. --resume --mobile --json 命中 0 筆時亦一致提供 mobile_brief
        with mock.patch.object(rp, "audit_sessions", return_value=([], {"listed": 0, "superseded_skipped": 0})):
            buf_empty_json = io.StringIO()
            with contextlib.redirect_stdout(buf_empty_json):
                rc_ej = rp.main(["--resume", "--mobile", "--json"])
            self.assertEqual(rc_ej, 0)
            payload_ej = json.loads(buf_empty_json.getvalue())
            self.assertEqual(payload_ej["resumed"], [])
            self.assertIn("mobile_brief", payload_ej)
            self.assertLessEqual(len(payload_ej["mobile_brief"].splitlines()), 15)

    def test_ambiguous_cid_full_id_and_fail_closed(self) -> None:
        gate = self._make_item("d302a119-gate-full", "BLOCKED_GATE", update_epoch=200)
        done = self._make_item("d302a119-done-full", "DONE", update_epoch=190)
        brief = rp.format_mobile_brief([gate, done], {"listed": 2, "superseded_skipped": 0}, 5.0)
        # 展示列維持 8 碼精簡，指令列必須使用完整 CID
        self.assertIn("`d302a119` [閘門]", brief)
        self.assertIn("--cid=d302a119-gate-full", brief)

        # 單一前綴命中兩筆非執行中對話必須 fail-closed
        with self.assertRaises(rp.AmbiguousCidError) as ctx:
            rp.select_targets([gate, done], ["d302a119"], include_waiting=False)
        self.assertEqual(len(ctx.exception.matches), 2)

        # 完整 CID 僅命中單一目標
        picked = rp.select_targets([gate, done], ["d302a119-gate-full"], include_waiting=False)
        self.assertEqual([it.cid for it in picked], ["d302a119-gate-full"])

        # 若某 CID 正好是另一筆更長 CID 的前綴，精確匹配應優先且不誤報衝突
        short_it = self._make_item("abc", "BLOCKED_GATE")
        long_it = self._make_item("abc-2", "DONE")
        exact_picked = rp.select_targets([short_it, long_it], ["abc"], include_waiting=False)
        self.assertEqual([it.cid for it in exact_picked], ["abc"])

        # CLI 遇到撞碼須回傳 exit code 2 且輸出 AMBIGUOUS_CID
        with mock.patch.object(rp, "audit_sessions", return_value=([gate, done], {"listed": 2, "superseded_skipped": 0})):
            buf_amb = io.StringIO()
            with contextlib.redirect_stdout(buf_amb):
                rc_amb = rp.main(["--resume", "--cid", "d302a119", "--dry-run", "--json"])
            self.assertEqual(rc_amb, 2)
            payload = json.loads(buf_amb.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error_code"], "AMBIGUOUS_CID")
            self.assertEqual(set(payload["matches"]), {"d302a119-gate-full", "d302a119-done-full"})

    def test_cid_shell_quoting_injection_and_newline_defense(self) -> None:
        # 1. $(id)、x";id;# 與 --dry-run 必須被 --cid=shlex.quote 安全包覆且不會被 shell 展開或誤判旗標
        for evil_cid in ("$(id)", 'x";id;#', "--dry-run"):
            item = self._make_item(evil_cid, "BLOCKED_GATE")
            brief = rp.format_mobile_brief(
                [item],
                {"listed": 1, "superseded_skipped": 0},
                5.0,
                script_cmd="python3 /tmp/radar.py",
            )
            self.assertLessEqual(len(brief.splitlines()), 15)
            cmd_line = brief.splitlines()[-1]
            self.assertIn("--cid=", cmd_line)
            code_match = cmd_line.split("`", 1)[1].rsplit("`", 1)[0]
            cid_arg_tok = next(tok for tok in code_match.split() if tok.startswith("--cid="))
            rendered = subprocess.run(
                ["/bin/sh", "-c", f"printf '%s' {cid_arg_tok}"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertEqual(rendered, f"--cid={evil_cid}")
            if evil_cid == "--dry-run":
                # 驗證 argparse 將 --cid=--dry-run 當成 --cid 值而非啟用 dry-run 旗標，並隔離派發鎖目錄防止污染真實環境
                with (
                    tempfile.TemporaryDirectory() as lock_dir,
                    mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_LOCK_DIR": lock_dir}),
                    mock.patch.object(rp, "audit_sessions", return_value=([item], {"listed": 1, "superseded_skipped": 0})),
                    mock.patch.object(rp, "resume_single_session", return_value={"ok": True, "source_cid": evil_cid, "spawned_cid": "new-1", "spawned_title": "ok", "project": "demo-proj", "via": "native-rpc"}) as m_resume,
                ):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = rp.main(["--resume", rendered, "--json"])
                    self.assertEqual(rc, 0)
                    self.assertFalse(m_resume.call_args.kwargs["dry_run"])

        # 2. 含空白的 $(echo PWNED) 亦因空白驗證而 fail-closed 略過指令
        space_cmd_item = self._make_item("$(echo PWNED)", "BLOCKED_GATE")
        space_brief = rp.format_mobile_brief([space_cmd_item], {"listed": 1, "superseded_skipped": 0}, 5.0)
        self.assertLessEqual(len(space_brief.splitlines()), 15)
        self.assertIn("CID 含異常字元，已略過自動指令", space_brief.splitlines()[-1])

        # 3. 含反引號的 CID 須使用多反引號圍欄，避免破壞 Markdown inline code
        bt_item = self._make_item("`id`", "BLOCKED_GATE")
        bt_brief = rp.format_mobile_brief([bt_item], {"listed": 1, "superseded_skipped": 0}, 5.0)
        self.assertLessEqual(len(bt_brief.splitlines()), 15)
        self.assertIn("``", bt_brief.splitlines()[-1])

        # 4. 含換行／Unicode 行分隔符／空白的 CID 須拒絕產生指令並壓平顯示，不突破 15 行上限
        for nl_cid in ("abc\nrm -rf /", "abc\rid", "abc\u2028id", "abc def"):
            nl_item = self._make_item(nl_cid, "BLOCKED_GATE")
            nl_brief = rp.format_mobile_brief([nl_item], {"listed": 1, "superseded_skipped": 0}, 5.0)
            self.assertLessEqual(len(nl_brief.splitlines()), 15)
            self.assertIn("CID 含異常字元，已略過自動指令", nl_brief)
            self.assertNotIn("rm -rf", nl_brief.splitlines()[-1])

    def test_sanitize_mobile_text_escapes_trailing_backslash_after_truncation(self) -> None:
        # 結尾反斜線須跳脫為 \\，避免跳脫 Markdown 連結的右中括號 ]
        self.assertEqual(rp._sanitize_mobile_text("Path\\", 24), "Path\\\\")
        item = self._make_item("abcd0000-1111", "DONE", title="Path\\")
        brief = rp.format_mobile_brief([item], {"listed": 1, "superseded_skipped": 0}, 5.0)
        self.assertIn("[Path\\\\](conversation://abcd0000-1111)", brief)

        # 先截斷再跳脫，確保截斷不會劈開跳脫對留下單一尾端反斜線
        self.assertEqual(rp._sanitize_mobile_text("a" * 22 + "\\" + "bb", 24), "a" * 22 + "\\\\…")
        self.assertEqual(rp._sanitize_mobile_text("a" * 22 + "\\\\" + "b", 24), "a" * 22 + "\\\\…")
        self.assertEqual(rp._sanitize_mobile_text("a" * 23 + "\\" + "b", 24), "a" * 23 + "…")


class StaleRunningAndArchiveDoneTests(unittest.TestCase):
    """驗證 RUNNING 閒置卡死告警（#44）與歷史 DONE 葉節點安全歸檔（#43）。"""

    def _write_transcript(
        self,
        brain_root: str,
        cid: str,
        events: list,
        *,
        # 維持 Optional 寫法以相容 Python 3.9，避免模組匯入時觸發 PEP 604 TypeError
        mtime_epoch: Optional[float] = None,
    ) -> str:
        log_dir = os.path.join(brain_root, cid, ".system_generated", "logs")
        os.makedirs(log_dir, exist_ok=True)
        tf = os.path.join(log_dir, "transcript.jsonl")
        with open(tf, "w", encoding="utf-8") as f:
            for ev in events:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        if mtime_epoch is not None:
            os.utime(tf, (mtime_epoch, mtime_epoch))
        return tf

    def _make_conv(self, cid: str, run_state: str, update_iso: str, title: str = "Task") -> dict:
        return {
            "id": cid,
            "metadata": {"projectId": "proj-1", "createTime": update_iso},
            "annotations": {"title": title, "archived": False},
            "state": {"runState": run_state, "updateTime": update_iso},
        }

    def test_stale_running_warning_uses_existing_fstat_mtime_and_never_auto_resumes(self) -> None:
        now = 1_800_000_000.0
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            cfg = os.path.join(tmp, "cfg")
            anc = os.path.join(tmp, "anc")
            os.makedirs(brain, exist_ok=True)
            os.makedirs(cfg, exist_ok=True)
            os.makedirs(anc, exist_ok=True)

            # 活躍中（5 分鐘前寫入）與疑似卡死（45 分鐘前寫入）
            self._write_transcript(
                brain,
                "run-fresh-001",
                [{"type": "PLANNER_RESPONSE", "status": "RUNNING", "content": "working"}],
                mtime_epoch=now - 300.0,
            )
            self._write_transcript(
                brain,
                "run-stale-002",
                [{"type": "PLANNER_RESPONSE", "status": "RUNNING", "content": "still running"}],
                mtime_epoch=now - 2700.0,
            )

            fresh_ts = rp.inspect_transcript(brain, "run-fresh-001")
            stale_ts = rp.inspect_transcript(brain, "run-stale-002")
            self.assertAlmostEqual(fresh_ts.mtime_epoch, now - 300.0, delta=2.0)
            self.assertAlmostEqual(stale_ts.mtime_epoch, now - 2700.0, delta=2.0)

            iso_now = "2027-01-15T08:00:00Z"
            convs = [
                self._make_conv("run-fresh-001", "RUN_STATE_RUNNING", iso_now, "Fresh run"),
                self._make_conv("run-stale-002", "RUN_STATE_RUNNING", iso_now, "Stuck run"),
            ]
            items, stats = rp.audit_sessions(
                conversations=convs,
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                caller_cid="",
                now_epoch=now,
            )
            by_id = {it.cid: it for it in items}
            self.assertEqual(by_id["run-fresh-001"].category, "RUNNING")
            self.assertFalse(by_id["run-fresh-001"].stale_running)
            self.assertEqual(by_id["run-fresh-001"].running_idle_mins, 0)

            self.assertEqual(by_id["run-stale-002"].category, "RUNNING")
            self.assertTrue(by_id["run-stale-002"].stale_running)
            self.assertEqual(by_id["run-stale-002"].running_idle_mins, 45)
            self.assertIn("疑似卡死", by_id["run-stale-002"].reason)

            # 絕不納入自動續跑目標
            selected = rp.select_targets(items, [], include_waiting=True)
            self.assertEqual(selected, [])

            md = rp.format_markdown_report(items, stats, 12.0)
            self.assertIn("**Stale Running**: 1", md)
            self.assertIn("45m", md)

    def test_parse_older_than_hours_rejects_invalid_values(self) -> None:
        self.assertEqual(rp.parse_older_than_hours("0"), 0.0)
        self.assertEqual(rp.parse_older_than_hours("24.5"), 24.5)
        for bad in (True, False, "", "   ", "-1", "nan", "inf", "-inf", "1e308", "abc"):
            with self.assertRaises(ValueError):
                rp.parse_older_than_hours(bad)

    def test_find_and_archive_done_sessions_is_strictly_fail_closed(self) -> None:
        # 2027-01-15T08:00:00Z = 1800000000.0
        now = 1_800_000_000.0
        old_iso = "2027-01-12T08:00:00Z"     # 72h ago
        recent_iso = "2027-01-15T06:00:00Z"  # 2h ago
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            cfg = os.path.join(tmp, "cfg")
            anc = os.path.join(tmp, "anc")
            os.makedirs(brain, exist_ok=True)
            os.makedirs(cfg, exist_ok=True)
            os.makedirs(anc, exist_ok=True)

            done_ev = [{"type": "PLANNER_RESPONSE", "status": "DONE", "content": "已完成交付，測試全部通過。"}]
            wait_ev = [
                {
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": '請選擇下一步。\n<!-- radar-state:{"v":1,"state":"WAITING_USER","reason":"choice","gate":null} -->',
                }
            ]
            gate_ev = [
                {
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": '等待人工核准。\n<!-- radar-state:{"v":1,"state":"BLOCKED_GATE","reason":"release","gate":"release_approval"} -->',
                }
            ]
            interrupted_ev = [{"type": "TOOL_RESULT", "status": "DONE", "content": "ok"}]

            old_mtime = now - (72 * 3600.0)
            for cid in (
                "done-old-001", "done-recent-002", "done-caller-003", "done-notime-004",
                "wait-old-005", "gate-old-006", "paused-old-007", "running-old-008",
                "bad-runstate-009", "bad-ann-010", "bad-state-011",
            ):
                ev = wait_ev if cid == "wait-old-005" else gate_ev if cid == "gate-old-006" else interrupted_ev if cid == "paused-old-007" else done_ev
                self._write_transcript(brain, cid, ev, mtime_epoch=old_mtime)

            bad_runstate_conv = self._make_conv("bad-runstate-009", "RUN_STATE_IDLE", old_iso, "Malformed runState")
            bad_runstate_conv["state"]["runState"] = False
            bad_ann_conv = self._make_conv("bad-ann-010", "RUN_STATE_IDLE", old_iso, "Malformed annotations")
            bad_ann_conv["annotations"] = "not-a-dict"
            bad_state_conv = self._make_conv("bad-state-011", "RUN_STATE_IDLE", old_iso, "Malformed state")
            bad_state_conv["state"] = "not-a-dict"

            convs = [
                self._make_conv("done-old-001", "RUN_STATE_IDLE", old_iso, "Old done"),
                self._make_conv("done-recent-002", "RUN_STATE_IDLE", recent_iso, "Recent done"),
                self._make_conv("done-caller-003", "RUN_STATE_IDLE", old_iso, "Caller done"),
                self._make_conv("done-notime-004", "RUN_STATE_IDLE", "", "Missing timestamp"),
                self._make_conv("wait-old-005", "RUN_STATE_IDLE", old_iso, "Old waiting"),
                self._make_conv("gate-old-006", "RUN_STATE_IDLE", old_iso, "Old gate"),
                self._make_conv("paused-old-007", "RUN_STATE_IDLE", old_iso, "Old paused"),
                self._make_conv("running-old-008", "RUN_STATE_RUNNING", old_iso, "Old running"),
                bad_runstate_conv,
                bad_ann_conv,
                bad_state_conv,
            ]
            targets = rp.find_archivable_done_sessions(
                older_than_hours=24.0,
                caller_cid="done-caller-003",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual([t["cid"] for t in targets], ["done-old-001"])

            with mock.patch.object(rp, "call_conversation_rpc") as m_rpc:
                dry_res = rp.archive_done_sessions(
                    older_than_hours=24.0,
                    dry_run=True,
                    caller_cid="done-caller-003",
                    brain_root=brain,
                    config_root=cfg,
                    anchor_root=anc,
                    conversations=convs,
                    now_epoch=now,
                )
                self.assertEqual(len(dry_res), 1)
                self.assertTrue(dry_res[0]["ok"])
                self.assertTrue(dry_res[0]["dry_run"])
                m_rpc.assert_not_called()

    def test_archive_done_cli_and_mutual_exclusion(self) -> None:
        # 互斥模式必須以 exit code 2 fail-closed
        for argv in (
            ["--archive-done", "--resume", "--json"],
            ["--archive-done", "--archive-superseded", "--json"],
            ["--archive-done", "--stats", "--json"],
            ["--archive-done", "--watch", "30", "--json"],
            ["--archive-done", "--explain", "abcd1234", "--json"],
            ["--archive-done", "--tree", "--json"],
            ["--explain", "abcd1234", "--older-than-hours", "12", "--json"],
            ["--archive-done", "--older-than-hours=-5", "--json"],
            ["--archive-done", "--older-than-hours", "-inf", "--json"],
            ["--archive-done", "--cid", "done-old-001", "--json"],
            ["--archive-superseded", "--older-than-hours", "48", "--json"],
            ["--resume", "--older-than-hours", "48", "--json"],
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = rp.main(argv)
            self.assertEqual(rc, 2, f"Expected exit code 2 for {argv}")
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload.get("error_code"), "INVALID_ARGS")

        # 正常 --archive-done --dry-run --json 流程
        fake_res = [{"cid": "done-old-001", "title": "Old done", "ok": True, "dry_run": True, "reason": "done"}]
        with mock.patch.object(rp, "archive_done_sessions", return_value=fake_res) as m_arch:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = rp.main(["--archive-done", "--older-than-hours", "48", "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            m_arch.assert_called_once_with(older_than_hours=48.0, limit=200, dry_run=True)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["older_than_hours"], 48.0)
            self.assertEqual(payload["count"], 1)

        # 縮寫旗標不得繞過互斥診斷檢查而被靜默忽略
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            with self.assertRaises(SystemExit) as ctx:
                rp.main(["--tree", "--older-than=12"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--older-than=12", err_buf.getvalue())

        # LoopbackRpcError 在 --json 模式下須輸出結構化 JSON 錯誤並保留 exit code 3
        with mock.patch.object(
            rp,
            "archive_done_sessions",
            side_effect=rp.LoopbackRpcError("RPC_FAILED", "loopback unavailable"),
        ):
            buf_json = io.StringIO()
            with contextlib.redirect_stdout(buf_json):
                rc = rp.main(["--archive-done", "--json"])
            self.assertEqual(rc, 3)
            err_payload = json.loads(buf_json.getvalue())
            self.assertFalse(err_payload["ok"])
            self.assertEqual(err_payload["error_code"], "RPC_FAILED")
            self.assertEqual(err_payload["detail"], "loopback unavailable")

            buf_txt = io.StringIO()
            with contextlib.redirect_stderr(buf_txt):
                rc_txt = rp.main(["--archive-done"])
            self.assertEqual(rc_txt, 3)
            self.assertIn("ERROR [RPC_FAILED]: loopback unavailable", buf_txt.getvalue())

        # 任一目標封存失敗須回傳 ok=False 與 exit code 1；空清單維持 ok=True 與 exit code 0
        partial_fail = [
            {"cid": "done-old-001", "title": "Old done", "ok": True, "reason": "done"},
            {"cid": "done-old-002", "title": "Fail done", "ok": False, "error": "boom", "reason": "done"},
        ]
        with mock.patch.object(rp, "archive_done_sessions", return_value=partial_fail):
            buf_fail = io.StringIO()
            with contextlib.redirect_stdout(buf_fail):
                rc_fail = rp.main(["--archive-done", "--json"])
            self.assertEqual(rc_fail, 1)
            fail_payload = json.loads(buf_fail.getvalue())
            self.assertFalse(fail_payload["ok"])
            self.assertEqual(fail_payload["count"], 2)

        with mock.patch.object(rp, "archive_done_sessions", return_value=[]):
            buf_empty = io.StringIO()
            with contextlib.redirect_stdout(buf_empty):
                rc_empty = rp.main(["--archive-done", "--json"])
            self.assertEqual(rc_empty, 0)
            self.assertTrue(json.loads(buf_empty.getvalue())["ok"])

    def test_archive_done_protects_predecessors_lineages_subagents_and_timestamps(self) -> None:
        now = 1_800_000_000.0
        old_iso = "2027-01-12T08:00:00Z"     # 72h ago
        recent_iso = "2027-01-15T06:00:00Z"  # 2h ago
        done_ev = [{"type": "PLANNER_RESPONSE", "status": "DONE", "content": "已完成交付，測試全部通過。"}]
        interrupted_ev = [{"type": "TOOL_RESULT", "status": "DONE", "content": "ok"}]
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            cfg = os.path.join(tmp, "cfg")
            anc = os.path.join(tmp, "anc")
            for d in (brain, cfg, anc):
                os.makedirs(d, exist_ok=True)

            old_mtime = now - (72 * 3600.0)
            # 1) 未封存前驅 A -> DONE tip B；若封存 B 會讓 A 復活為幽靈 PAUSED_INTERRUPTED
            for cid in ("pred-a", "tip-b", "pred-arch", "tip-ok", "lin-1", "lin-2"):
                self._write_transcript(brain, cid, interrupted_ev if cid in {"pred-a", "lin-1"} else done_ev, mtime_epoch=old_mtime)
            # 2) 父節點 P 及其子代理（活躍中、近期、呼叫端、多跳活躍、已閒置完成）
            for cid in ("p-run", "s-run", "p-rec", "s-rec", "p-call", "s-call", "p-deep", "s1-mid", "s2-run", "p-ok", "s-ok"):
                self._write_transcript(brain, cid, done_ev, mtime_epoch=old_mtime)
            # 3) 畸形 metadata、缺 state.updateTime、以及 transcript 有近期使用者訊息
            self._write_transcript(brain, "bad-meta", done_ev, mtime_epoch=old_mtime)
            self._write_transcript(brain, "no-upd", done_ev, mtime_epoch=old_mtime)
            self._write_transcript(
                brain,
                "new-user",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": recent_iso, "content": "follow up"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "已完成交付，測試全部通過。"},
                ],
                mtime_epoch=old_mtime,
            )

            tip_b = self._make_conv("tip-b", "RUN_STATE_IDLE", old_iso, "Tip B")
            tip_b["metadata"]["tags"] = ["resumed-from:pred-a"]
            pred_arch = self._make_conv("pred-arch", "RUN_STATE_IDLE", old_iso, "Archived Pred")
            pred_arch["annotations"]["archived"] = True
            tip_ok = self._make_conv("tip-ok", "RUN_STATE_IDLE", old_iso, "Tip OK")
            tip_ok["metadata"]["tags"] = ["resumed-from:pred-arch"]
            lin_1 = self._make_conv("lin-1", "RUN_STATE_IDLE", old_iso, "Lineage 1")
            lin_1["metadata"]["tags"] = ["lineage:demo-lin"]
            lin_2 = self._make_conv("lin-2", "RUN_STATE_IDLE", old_iso, "Lineage 2")
            lin_2["metadata"]["tags"] = ["lineage:demo-lin"]

            def _sub(cid: str, parent: str, state: str, upd: str) -> dict:
                c = self._make_conv(cid, state, upd, cid)
                c["metadata"]["parentConversationId"] = parent
                return c

            bad_meta = self._make_conv("bad-meta", "RUN_STATE_IDLE", old_iso, "Bad Meta")
            bad_meta["metadata"] = "not-a-dict"
            no_upd = self._make_conv("no-upd", "RUN_STATE_IDLE", old_iso, "No UpdateTime")
            no_upd["state"].pop("updateTime", None)

            convs = [
                self._make_conv("pred-a", "RUN_STATE_IDLE", old_iso, "Pred A"),
                tip_b,
                pred_arch,
                tip_ok,
                lin_1,
                lin_2,
                self._make_conv("p-run", "RUN_STATE_IDLE", old_iso, "Parent running sub"),
                _sub("s-run", "p-run", "RUN_STATE_RUNNING", old_iso),
                self._make_conv("p-rec", "RUN_STATE_IDLE", old_iso, "Parent recent sub"),
                _sub("s-rec", "p-rec", "RUN_STATE_IDLE", recent_iso),
                self._make_conv("p-call", "RUN_STATE_IDLE", old_iso, "Parent caller sub"),
                _sub("s-call", "p-call", "RUN_STATE_IDLE", old_iso),
                self._make_conv("p-deep", "RUN_STATE_IDLE", old_iso, "Parent deep sub"),
                _sub("s1-mid", "p-deep", "RUN_STATE_IDLE", old_iso),
                _sub("s2-run", "s1-mid", "RUN_STATE_RUNNING", old_iso),
                self._make_conv("p-ok", "RUN_STATE_IDLE", old_iso, "Parent idle old sub"),
                _sub("s-ok", "p-ok", "RUN_STATE_IDLE", old_iso),
                bad_meta,
                no_upd,
                self._make_conv("new-user", "RUN_STATE_IDLE", old_iso, "Lagging updateTime"),
            ]
            targets = rp.find_archivable_done_sessions(
                older_than_hours=24.0,
                caller_cid="s-call",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual(sorted(t["cid"] for t in targets), ["p-ok", "tip-ok"])


if __name__ == "__main__":
    unittest.main()
