#!/usr/bin/env python3
"""
檔案用途：驗證 Tier-2 EOF 狀態契約（<!-- radar-state -->）、fail-closed --include-waiting、--explain 追蹤一致性，以及續跑前唯讀 Git 工作區漂移防護（DRIFTED_WORKTREE）。
設計邊界：僅使用 Python 3.9+ 標準函式庫、tempfile.TemporaryDirectory() 與合成 Git 作者身分，零真實路徑、零網路連線。
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SCRIPTS_DIR = os.path.join(_REPO_ROOT, "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import radar_enrich as re_enrich  # noqa: E402
import radar_explain as rx  # noqa: E402
import radar_guardrails as rg  # noqa: E402
import radar_text_hygiene as rth  # noqa: E402
import resume_paused as rp  # noqa: E402


_GIT_ENV = {
    "GIT_AUTHOR_NAME": "Example Tester",
    "GIT_AUTHOR_EMAIL": "tester@example.com",
    "GIT_COMMITTER_NAME": "Example Tester",
    "GIT_COMMITTER_EMAIL": "tester@example.com",
}


def _git(repo: str, *args: str, env_extra: dict[str, str] | None = None) -> str:
    extra = dict(_GIT_ENV)
    if env_extra:
        extra.update(env_extra)
    env = rg.sanitized_git_env(extra)
    proc = subprocess.run(
        ["git", "-C", repo, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        check=True,
    )
    return proc.stdout.strip()


def _init_synth_repo(repo: str, *, commit_epoch: int = 1798300000) -> str:
    os.makedirs(repo, exist_ok=True)
    subprocess.run(
        ["git", "init", "-b", "main", repo],
        check=True,
        env=rg.sanitized_git_env(_GIT_ENV),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _git(repo, "config", "commit.gpgsign", "false")
    app = os.path.join(repo, "app.py")
    with open(app, "w", encoding="utf-8") as f:
        f.write("print('v1')\n")
    _git(repo, "add", "app.py")
    stamp = f"{commit_epoch} +0000"
    _git(
        repo,
        "commit",
        "-m",
        "initial commit",
        env_extra={"GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_DATE": stamp},
    )
    os.utime(app, (commit_epoch, commit_epoch))
    os.utime(repo, (commit_epoch, commit_epoch))
    return _git(repo, "rev-parse", "HEAD")


def _make_conv(cid: str, *, title: str = "Synth Session", project_id: str = "proj-1", run_state: str = "RUN_STATE_IDLE") -> dict:
    return {
        "id": cid,
        "metadata": {"projectId": project_id, "createTime": "2026-12-28T10:00:00Z"},
        "annotations": {"title": title},
        "state": {"runState": run_state, "updateTime": "2026-12-28T10:05:00Z"},
    }


def _make_done_ts(content: str) -> rp.TranscriptSummary:
    return rp.TranscriptSummary(
        exists=True,
        step_count=2,
        planner_count=1,
        last_user_epoch=1798300000.0,
        last_user_text="Run synthetic task",
        last_type="PLANNER_RESPONSE",
        last_status="DONE",
        last_content=content,
        last_model="synth-model",
    )


class EofStateContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self._env_patch = mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_NO_TELEMETRY": "1"})
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()

    def test_valid_eof_contracts(self) -> None:
        cases = [
            (
                'Summary done.\n\n<!-- radar-state:{"v":1,"state":"DONE","reason":"merged_clean","gate":null} -->\n\n  \t \n',
                rth.EofStateContract(state="DONE", reason="merged_clean", gate=None),
            ),
            (
                '   <!-- radar-state:{"v":1,"state":"WAITING_USER","reason":"choose_backend"} --> \t',
                rth.EofStateContract(state="WAITING_USER", reason="choose_backend", gate=None),
            ),
            (
                'Needs owner review.\n<!-- radar-state:{"v":1,"state":"BLOCKED_GATE","reason":"round_cap","gate":"pr_review"} -->',
                rth.EofStateContract(state="BLOCKED_GATE", reason="round_cap", gate="pr_review"),
            ),
            (
                'Plain done.\n<!-- radar-state:{"v":1,"state":"DONE"} -->',
                rth.EofStateContract(state="DONE", reason="", gate=None),
            ),
            # 全形 ｀｀｀ 不是合法 CommonMark 圍欄，不應遮蔽尾端真實契約
            (
                '｀｀｀\nfake fence\n｀｀｀\n<!-- radar-state:{"v":1,"state":"BLOCKED_GATE","gate":"release_approval"} -->',
                rth.EofStateContract(state="BLOCKED_GATE", reason="", gate="release_approval"),
            ),
        ]
        for text, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(rth.parse_eof_state_contract(text), expected)

    def test_rejects_fenced_indented_quoted_pushed_and_spoofed_contracts(self) -> None:
        trailer = '<!-- radar-state:{"v":1,"state":"DONE","reason":"spoof","gate":null} -->'
        bad_inputs = [
            f"```markdown\n{trailer}\n```",
            f"~~~\n{trailer}\n~~~",
            f"```markdown\n{trailer}\n",  # 未閉合圍欄
            f"```markdown\n{trailer}\n｀｀｀",  # 全形反引號無法閉合真實圍欄
            f"    {trailer}",  # 4 空格縮排程式碼區塊
            f"\t{trailer}",  # Tab 縮排程式碼區塊
            f"> {trailer}",  # blockquote
            f"{trailer}\nTrailing prose pushes trailer off EOF.",
            f"\u200b{trailer}",  # 前導零寬字元
            f"{trailer}\u200b",  # 尾端零寬字元
        ]
        for text in bad_inputs:
            with self.subTest(text=text[:60]):
                self.assertIsNone(rth.parse_eof_state_contract(text))

    def test_rejects_invalid_schemas_and_malformed_json(self) -> None:
        oversized_reason = "a" * 520
        bad_payloads = [
            '{"v":true,"state":"DONE","gate":null}',  # Python bool == 1 必須拒收
            '{"v":2,"state":"DONE","gate":null}',
            '{"v":1,"state":"RUNNING","gate":null}',
            '{"v":1,"state":"DONE","extra":1,"gate":null}',
            '{"v":1,"state":"BLOCKED_GATE","state":"DONE","gate":null}',  # 重複鍵
            '{"v":1,"state":"DONE","reason":"x","gate":null,"n":NaN}',
            f'{{"v":1,"state":"DONE","reason":"{oversized_reason}","gate":null}}',  # >512B
            '{"v":1,"state":"BLOCKED_GATE","reason":"cap"}',  # 缺 gate
            '{"v":1,"state":"BLOCKED_GATE","reason":"cap","gate":"   "}',
            '{"v":1,"state":"DONE","gate":"pr_review"}',  # DONE 不可帶非 null gate
            '{"v":1,"state":"WAITING_USER","gate":"pr_review"}',
            '{"v":1,"state":"DONE","reason":"bad\\u0007ctrl","gate":null}',
            '{"v":1,"state":"DONE","reason":"bad\\u200bzwsp","gate":null}',
            '{"v":1,"state":"DONE","reason":"' + ("r" * 65) + '","gate":null}',
            '{"v":1,"state":"BLOCKED_GATE","gate":"' + ("g" * 65) + '"}',
        ]
        for raw in bad_payloads:
            with self.subTest(raw=raw[:80]):
                self.assertIsNone(rth.parse_eof_state_contract(f"<!-- radar-state:{raw} -->"))
        # 孤立 UTF-16 surrogate 不得於 UTF-8 長度檢查拋出 UnicodeEncodeError 中斷掃描
        self.assertIsNone(
            rth.parse_eof_state_contract('<!-- radar-state:{"v":1,"state":"DONE","reason":"bad\ud800"} -->')
        )

    def test_unstripped_indented_contract_and_lone_surrogate_audit_safety(self) -> None:
        store = rp.AnchorLineageStore()
        # 4 空格縮排範例在 classify_leaf_session 與 explain_session 中均不得因前置 .strip() 升級為權威 eof_contract
        indented_wait = '    <!-- radar-state:{"v":1,"state":"WAITING_USER","reason":"example_only"} -->'
        it_ind = rp.classify_leaf_session(
            _make_conv("cid-indented-wait"),
            _make_done_ts(indented_wait),
            store,
            "example",
            "",
        )
        self.assertNotEqual(it_ind.state_source, "eof_contract")
        self.assertEqual(
            rp.select_targets([it_ind], cid_filters=[], include_waiting=True),
            [],
        )

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            cfg = os.path.join(tmp, "cfg")
            anc = os.path.join(tmp, "anc")
            os.makedirs(cfg, exist_ok=True)
            os.makedirs(anc, exist_ok=True)

            # 1) explain_session 對 4 空格縮排範例同樣不可標為 eof_contract_waiting_user
            ind_logs = os.path.join(brain, "cid-ind-exp", ".system_generated", "logs")
            os.makedirs(ind_logs, exist_ok=True)
            with open(os.path.join(ind_logs, "transcript.jsonl"), "w", encoding="utf-8") as f:
                f.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "content": indented_wait,
                        }
                    )
                    + "\n"
                )
            rep_ind = rx.explain_session(
                "cid-ind-exp",
                conversations=[_make_conv("cid-ind-exp")],
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                now_epoch=1798301000.0,
                rp_mod=rp,
            )
            self.assertNotEqual(rep_ind["matched_rule"]["source"], "eof_contract")

            # 2) transcript.jsonl 含孤立 surrogate \ud800 時 audit_sessions 不可崩潰，並應退回 Tier-3 安全閘門
            sur_logs = os.path.join(brain, "cid-surrogate", ".system_generated", "logs")
            os.makedirs(sur_logs, exist_ok=True)
            with open(os.path.join(sur_logs, "transcript.jsonl"), "w", encoding="utf-8") as f:
                f.write(
                    '{"type":"PLANNER_RESPONSE","status":"DONE","content":"Awaiting owner approval.\\n'
                    '<!-- radar-state:{\\"v\\":1,\\"state\\":\\"DONE\\",\\"reason\\":\\"bad\\ud800\\"} -->"}\n'
                )
            items, _ = rp.audit_sessions(
                conversations=[_make_conv("cid-surrogate")],
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                max_age_hours=0,
                now_epoch=1798301000.0,
            )
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].category, "BLOCKED_GATE")
            self.assertEqual(items[0].state_source, "heuristic_fallback")

            # 3) 第五節位於前段未閉合圍欄內時，必須保留圍欄上下文拒收偽造契約（而已閉合圍欄仍允許後方真實第五節契約）
            snap_unclosed_wait = os.path.join(tmp, "snap-unclosed-wait.md")
            with open(snap_unclosed_wait, "w", encoding="utf-8") as f:
                f.write(
                    "## 1. Template\n```markdown\n## 5. Next steps\n"
                    "Awaiting owner approval.\n"
                    '<!-- radar-state:{"v":1,"state":"WAITING_USER","reason":"spoof"} -->\n'
                )
            snap_unclosed_done = os.path.join(tmp, "snap-unclosed-done.md")
            with open(snap_unclosed_done, "w", encoding="utf-8") as f:
                f.write(
                    "## 1. Template\n````markdown\n## 5. Next steps\n"
                    "Awaiting owner approval.\n```\n"
                    '<!-- radar-state:{"v":1,"state":"DONE","reason":"spoof"} -->\n'
                )
            snap_closed_gate_info = os.path.join(tmp, "snap-closed-gate-info.md")
            with open(snap_closed_gate_info, "w", encoding="utf-8") as f:
                f.write(
                    "## 1. Notes\n```owner approval required\ncode\n```\n"
                    "## 5. Next steps\n"
                    '<!-- radar-state:{"v":1,"state":"WAITING_USER","reason":"real_choice"} -->\n'
                )
            relays_dir = os.path.join(anc, ".relays")
            os.makedirs(relays_dir, exist_ok=True)
            for cid_s, snap_p in (
                ("cid-sec5-unclosed-wait", snap_unclosed_wait),
                ("cid-sec5-unclosed-done", snap_unclosed_done),
                ("cid-sec5-closed-ok", snap_closed_gate_info),
            ):
                skey = rp.session_key_for_cid(cid_s)
                with open(os.path.join(relays_dir, f"relay-{skey}.json"), "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "source_cid": f"parent-{cid_s}",
                            "spawned_cid": cid_s,
                            "created_at": 1798300000.0,
                            "snapshot_path": snap_p,
                        },
                        f,
                    )
            sec_store = rp.load_anchor_store(anc)
            unstarted_ts = rp.TranscriptSummary(exists=False, step_count=0, planner_count=0)
            it_unc_wait = rp.classify_leaf_session(
                _make_conv("cid-sec5-unclosed-wait"), unstarted_ts, sec_store, "example", ""
            )
            self.assertEqual(it_unc_wait.category, "BLOCKED_GATE")
            self.assertEqual(it_unc_wait.state_source, "anchor_section5")

            rep_unc_done = rx.explain_session(
                "cid-sec5-unclosed-done",
                conversations=[_make_conv("cid-sec5-unclosed-done")],
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                now_epoch=1798301000.0,
                rp_mod=rp,
            )
            self.assertEqual(rep_unc_done["effective_status"], "BLOCKED_GATE")
            self.assertNotEqual(rep_unc_done["matched_rule"]["source"], "eof_contract")
            self.assertTrue(rep_unc_done["matched_rule"]["rule_id"].startswith("section5_"))

            it_closed_ok = rp.classify_leaf_session(
                _make_conv("cid-sec5-closed-ok"), unstarted_ts, sec_store, "example", ""
            )
            self.assertEqual(it_closed_ok.category, "WAITING_USER")
            self.assertEqual(it_closed_ok.state_source, "eof_contract")

    def test_tier2_precedence_section5_and_fail_closed_include_waiting(self) -> None:
        store = rp.AnchorLineageStore()
        # 1. DONE 契約優先於內文 owner approval 與 Option A/B
        it_done = rp.classify_leaf_session(
            _make_conv("cid-eof-done"),
            _make_done_ts(
                "Updated docs about owner approval and Option A vs Option B.\n"
                '<!-- radar-state:{"v":1,"state":"DONE","reason":"docs_complete","gate":null} -->'
            ),
            store,
            "example",
            "",
        )
        self.assertEqual(it_done.category, "DONE")
        self.assertEqual(it_done.state_source, "eof_contract")

        # 2. BLOCKED_GATE 契約在平淡文字上仍立即阻擋
        it_gate = rp.classify_leaf_session(
            _make_conv("cid-eof-gate"),
            _make_done_ts(
                "All checks ran cleanly.\n"
                '<!-- radar-state:{"v":1,"state":"BLOCKED_GATE","reason":"prod_deploy","gate":"release_approval"} -->'
            ),
            store,
            "example",
            "",
        )
        self.assertEqual(it_gate.category, "BLOCKED_GATE")
        self.assertEqual(it_gate.state_source, "eof_contract")
        self.assertIn("release_approval", it_gate.reason)

        # 3. 顯式 WAITING_USER vs 啟發式 WAITING_USER：批次 --include-waiting 僅放行顯式契約
        it_wait_contract = rp.classify_leaf_session(
            _make_conv("cid-wait-eof"),
            _make_done_ts(
                "Please choose.\n"
                '<!-- radar-state:{"v":1,"state":"WAITING_USER","reason":"pick_db","gate":null} -->'
            ),
            store,
            "example",
            "",
        )
        it_wait_heuristic = rp.classify_leaf_session(
            _make_conv("cid-wait-heur"),
            _make_done_ts("Option A vs Option B, which one?"),
            store,
            "example",
            "",
        )
        self.assertEqual(it_wait_contract.category, "WAITING_USER")
        self.assertEqual(it_wait_contract.state_source, "eof_contract")
        self.assertEqual(it_wait_heuristic.category, "WAITING_USER")
        self.assertEqual(it_wait_heuristic.state_source, "heuristic_fallback")

        # 4. 閒置交接筆記第五節的 EOF 契約優先於 PAUSED_UNSTARTED，且啟發式第五節 WAITING_USER 同樣遭 --include-waiting 攔截
        with tempfile.TemporaryDirectory() as tmp:
            snap_eof = os.path.join(tmp, "snap-eof.md")
            with open(snap_eof, "w", encoding="utf-8") as f:
                f.write(
                    "## 1. Goal\nCheck\n\n## 5. Next steps\n"
                    '<!-- radar-state:{"v":1,"state":"BLOCKED_GATE","reason":"need_signoff","gate":"owner_signoff"} -->\n'
                )
            snap_heur = os.path.join(tmp, "snap-heur.md")
            with open(snap_heur, "w", encoding="utf-8") as f:
                f.write("## 1. Goal\nCheck\n\n## 5. Next steps\nWould you like me to proceed?\n")

            sec_store = rp.AnchorLineageStore(
                available=True,
                incoming_by_spawned={
                    "cid-idle-eof": {"source_cid": "p1", "spawned_cid": "cid-idle-eof", "snapshot_path": snap_eof},
                    "cid-idle-heur": {"source_cid": "p2", "spawned_cid": "cid-idle-heur", "snapshot_path": snap_heur},
                },
            )
            unstarted_ts = rp.TranscriptSummary(exists=True, step_count=1, planner_count=0)
            it_idle_eof = rp.classify_leaf_session(
                _make_conv("cid-idle-eof"), unstarted_ts, sec_store, "example", ""
            )
            it_idle_heur = rp.classify_leaf_session(
                _make_conv("cid-idle-heur"), unstarted_ts, sec_store, "example", ""
            )
            self.assertEqual(it_idle_eof.category, "BLOCKED_GATE")
            self.assertEqual(it_idle_eof.state_source, "eof_contract")
            self.assertEqual(it_idle_heur.category, "WAITING_USER")
            self.assertEqual(it_idle_heur.state_source, "anchor_section5")

            # 批次 --include-waiting 僅放行 eof_contract
            bulk = rp.select_targets(
                [it_wait_contract, it_wait_heuristic, it_idle_heur, it_gate],
                cid_filters=[],
                include_waiting=True,
            )
            self.assertEqual([x.cid for x in bulk], ["cid-wait-eof"])

            # 顯式 --cid 仍可指名啟發式 WAITING_USER
            explicit = rp.select_targets(
                [it_wait_contract, it_wait_heuristic, it_idle_heur],
                cid_filters=["cid-wait-heur"],
                include_waiting=False,
            )
            self.assertEqual([x.cid for x in explicit], ["cid-wait-heur"])

            # --scan --json 應揭露 state_source
            with mock.patch.object(
                rp,
                "audit_sessions",
                return_value=([it_wait_contract], {"listed": 1, "superseded_skipped": 0, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0}),
            ):
                buf = io.StringIO()
                with mock.patch.object(sys, "argv", ["resume_paused.py", "--scan", "--json"]):
                    with redirect_stdout(buf):
                        rc = rp.main()
            self.assertEqual(rc, 0)
            scan_data = json.loads(buf.getvalue())
            self.assertEqual(scan_data["sessions"][0]["state_source"], "eof_contract")

    def test_explain_traces_eof_contract_and_rejects_drift_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            cfg = os.path.join(tmp, "cfg")
            anc = os.path.join(tmp, "anc")
            os.makedirs(cfg, exist_ok=True)
            os.makedirs(anc, exist_ok=True)

            log_dir = os.path.join(brain, "cid-exp-eof", ".system_generated", "logs")
            os.makedirs(log_dir, exist_ok=True)
            with open(os.path.join(log_dir, "transcript.jsonl"), "w", encoding="utf-8") as f:
                f.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "content": 'All done.\n<!-- radar-state:{"v":1,"state":"BLOCKED_GATE","reason":"cap","gate":"pr_review"} -->',
                        }
                    )
                    + "\n"
                )

            snap_sec5 = os.path.join(tmp, "snap-sec5.md")
            with open(snap_sec5, "w", encoding="utf-8") as f:
                f.write(
                    "## 5. Next steps\n"
                    '<!-- radar-state:{"v":1,"state":"WAITING_USER","reason":"pick_option","gate":null} -->\n'
                )
            relays_dir = os.path.join(anc, ".relays")
            os.makedirs(relays_dir, exist_ok=True)
            skey = rp.session_key_for_cid("cid-exp-sec5")
            with open(os.path.join(relays_dir, f"relay-{skey}.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source_cid": "cid-parent-1",
                        "spawned_cid": "cid-exp-sec5",
                        "created_at": 1798300000.0,
                        "snapshot_path": snap_sec5,
                    },
                    f,
                )

            convs = [
                _make_conv("cid-exp-eof", title="Explain EOF"),
                _make_conv("cid-exp-sec5", title="Explain Sec5 EOF"),
            ]
            rep_eof = rx.explain_session(
                "cid-exp-eof",
                conversations=convs,
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                now_epoch=1798301000.0,
                rp_mod=rp,
            )
            self.assertEqual(rep_eof["effective_status"], "BLOCKED_GATE")
            self.assertEqual(rep_eof["matched_rule"]["source"], "eof_contract")
            self.assertEqual(rep_eof["matched_rule"]["rule_id"], "eof_contract_blocked_gate")
            self.assertEqual(rep_eof["rule_trace"][5]["verdict"], "MATCH")
            self.assertEqual(rep_eof["rule_trace"][6]["verdict"], "SKIP")

            rep_sec5 = rx.explain_session(
                "cid-exp-sec5",
                conversations=convs,
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                now_epoch=1798301000.0,
                rp_mod=rp,
            )
            self.assertEqual(rep_sec5["effective_status"], "WAITING_USER")
            self.assertEqual(rep_sec5["matched_rule"]["source"], "eof_contract")
            self.assertEqual(rep_sec5["matched_rule"]["rule_id"], "section5_eof_contract_waiting_user")

            # --explain / --tree 必須拒絕混用 --allow-drift / --inject-git-delta
            for bad_flag in ("--allow-drift", "--inject-git-delta"):
                err_buf = io.StringIO()
                out_buf = io.StringIO()
                with mock.patch.object(sys, "argv", ["resume_paused.py", "--tree", bad_flag, "--json"]):
                    with redirect_stdout(out_buf), redirect_stderr(err_buf):
                        rc = rp.main()
                self.assertEqual(rc, 2)
                self.assertEqual(json.loads(out_buf.getvalue())["error_code"], "INVALID_ARGS")


class PreResumeGitDriftGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_lock_ctx = tempfile.TemporaryDirectory()
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "AGY_SESSION_RADAR_LOCK_DIR": self._tmp_lock_ctx.name,
                "AGY_SESSION_RADAR_NO_TELEMETRY": "1",
            },
        )
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp_lock_ctx.cleanup()

    def test_non_git_and_missing_paths_skip_subprocesses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain_dir = os.path.join(tmp, "plain")
            os.makedirs(plain_dir, exist_ok=True)
            missing_dir = os.path.join(tmp, "does-not-exist")
            with mock.patch.object(rg.subprocess, "run", side_effect=AssertionError("git must not run")):
                r1 = rg.evaluate_worktree_drift(plain_dir, pause_epoch=1798300000.0)
                r2 = rg.evaluate_worktree_drift(missing_dir, pause_epoch=1798300000.0)
            self.assertEqual((r1.checked, r1.ok, r1.reasons), (False, True, ()))
            self.assertEqual((r2.checked, r2.ok, r2.reasons), (False, True, ()))

    def test_clean_repo_and_anchor_ref_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            base_epoch = 1798300000
            sha = _init_synth_repo(repo, commit_epoch=base_epoch)
            snap = os.path.join(tmp, "snapshot.md")
            with open(snap, "w", encoding="utf-8") as f:
                f.write(f"- **Base Commit**: `{sha}`\n- **Branch**: `main`\n")

            # radar_enrich._read_anchor_git_ref 必須委派並阻擋 symlink
            self.assertEqual(re_enrich._read_anchor_git_ref({"snapshot_path": snap}), (sha, "main"))
            link_path = os.path.join(tmp, "link.md")
            os.symlink(snap, link_path)
            self.assertEqual(rg.read_anchor_git_ref({"snapshot_path": link_path}), ("", ""))
            # snapshot_path 含嵌合 NUL 位元組時不可拋出 ValueError，必須平順退回有效的 anchor_path
            self.assertEqual(
                re_enrich._read_anchor_git_ref({"snapshot_path": "bad\x00path", "anchor_path": snap}),
                (sha, "main"),
            )
            # 大量連續空白行不得觸發跨行空白量詞回溯（ReDoS）
            blank_heavy = os.path.join(tmp, "blank-heavy.md")
            with open(blank_heavy, "w", encoding="utf-8") as f:
                f.write(("\n" * 2048) + f"  * **Base Commit**: `{sha}`\n  - **Branch**: `main`\n")
            t_start = time.perf_counter()
            self.assertEqual(rg.read_anchor_git_ref({"snapshot_path": blank_heavy}), (sha, "main"))
            self.assertLess(time.perf_counter() - t_start, 0.2)

            report = rg.evaluate_worktree_drift(
                repo,
                incoming_relay={"snapshot_path": snap},
                pause_epoch=base_epoch + 10,
            )
            self.assertTrue(report.checked)
            self.assertTrue(report.ok)
            self.assertFalse(report.hard_block)

    def test_mode_a_branch_change_detached_and_head_moved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            base_epoch = 1798300000
            sha1 = _init_synth_repo(repo, commit_epoch=base_epoch)
            snap = os.path.join(tmp, "snapshot.md")
            with open(snap, "w", encoding="utf-8") as f:
                f.write(f"- **Base Commit**: `{sha1}`\n- **Branch**: `main`\n")

            # 1) 同分支推進 HEAD（包含刻意觸發關鍵字 "continue fixing" 之 commit message）
            app = os.path.join(repo, "app.py")
            with open(app, "w", encoding="utf-8") as f:
                f.write("print('v2')\n")
            _git(repo, "add", "app.py")
            stamp2 = f"{base_epoch + 60} +0000"
            _git(
                repo,
                "commit",
                "-m",
                "docs: continue fixing typo later",
                env_extra={"GIT_AUTHOR_DATE": stamp2, "GIT_COMMITTER_DATE": stamp2},
            )
            os.utime(app, (base_epoch + 60, base_epoch + 60))

            rep_moved = rg.evaluate_worktree_drift(
                repo, incoming_relay={"snapshot_path": snap}, pause_epoch=base_epoch + 10
            )
            self.assertTrue(rep_moved.checked)
            self.assertFalse(rep_moved.ok)
            self.assertFalse(rep_moved.hard_block)
            self.assertTrue(any(r.startswith("HEAD_MOVED:") for r in rep_moved.reasons))

            # 驗證 CLI：批次 --resume 阻擋；單點 --cid --inject-git-delta 放行且不讓 commit message 誤觸 cross_vendor_review
            item_gate = rp.SessionAuditItem(
                cid="cid-drift-gate",
                title="Drifted Gate",
                project_id="p1",
                project_name="example",
                workspace_path=repo,
                run_state="RUN_STATE_IDLE",
                category="BLOCKED_GATE",
                reason="gate",
                update_epoch=base_epoch + 10,
                step_count=3,
                incoming_relay={"snapshot_path": snap},
                state_source="eof_contract",
            )
            item_paused = rp.SessionAuditItem(
                cid="cid-drift-paused",
                title="Drifted Paused",
                project_id="p1",
                project_name="example",
                workspace_path=repo,
                run_state="RUN_STATE_IDLE",
                category="PAUSED_INTERRUPTED",
                reason="mid",
                update_epoch=base_epoch + 10,
                step_count=3,
                incoming_relay={"snapshot_path": snap},
                state_source="structural",
            )
            fake_stats = {"listed": 1, "superseded_skipped": 0, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0}
            with mock.patch.object(rp, "audit_sessions", return_value=([item_paused], fake_stats)):
                buf_bulk = io.StringIO()
                with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--dry-run", "--json"]):
                    with redirect_stdout(buf_bulk):
                        rc_bulk = rp.main()
                self.assertEqual(rc_bulk, 0)
                bulk_data = json.loads(buf_bulk.getvalue())
                self.assertEqual(bulk_data["resumed"], [])
                self.assertEqual(bulk_data["skipped"][0]["skipped_reason"], "DRIFTED_WORKTREE")
                self.assertFalse(bulk_data["skipped"][0]["hard_block"])

            captured_prompt: dict[str, str] = {}

            def _fake_rpc(method: str, body: dict, **_kw):
                if method == "CreateConversation":
                    captured_prompt["text"] = body["prompt"][0]["text"]
                    return {"conversation": {"id": "spawned-drift-1"}}
                return {"conversation": {"id": "cid-drift-gate", "annotations": {"archived": True}}}

            # 每次 live CLI 測試皆配置獨立暫存鎖目錄，避免寫入開發者真實家目錄或受前次 30s 冷卻收據干擾
            for run_idx in (1, 2):
                fresh_lock_dir = os.path.join(tmp, f"locks-live-{run_idx}")
                with mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_LOCK_DIR": fresh_lock_dir}), mock.patch.object(
                    rp, "audit_sessions", return_value=([item_gate], fake_stats)
                ), mock.patch.object(rp, "call_conversation_rpc", side_effect=_fake_rpc):
                    buf_inj = io.StringIO()
                    with mock.patch.object(
                        sys,
                        "argv",
                        [
                            "resume_paused.py",
                            "--resume",
                            "--cid",
                            "cid-drift-gate",
                            "--inject-git-delta",
                            "--prompt",
                            "Status report only",
                            "--no-archive-source",
                            "--json",
                        ],
                    ):
                        with redirect_stdout(buf_inj):
                            rc_inj = rp.main()
                self.assertEqual(rc_inj, 0)
                inj_data = json.loads(buf_inj.getvalue())
                self.assertEqual(len(inj_data["resumed"]), 1)
                self.assertTrue(inj_data["resumed"][0]["drift_delta_injected"])
                self.assertFalse(inj_data["resumed"][0]["cross_vendor_review"])
            self.assertIn("[SYSTEM WORKTREE DRIFT NOTICE]", captured_prompt["text"])
            self.assertIn("continue fixing", captured_prompt["text"])
            self.assertNotIn(rp.CROSS_VENDOR_REVIEW_TAG, captured_prompt["text"])

            # 2) Detached HEAD / 分支切換 -> hard_block=True；--inject-git-delta 仍拒收，僅單點 --allow-drift 可覆寫
            _git(repo, "checkout", "--detach", sha1)
            rep_det = rg.evaluate_worktree_drift(
                repo, incoming_relay={"snapshot_path": snap}, pause_epoch=base_epoch + 10
            )
            self.assertTrue(rep_det.hard_block)
            self.assertTrue(any(r.startswith("BRANCH_CHANGED:main->HEAD") for r in rep_det.reasons))

            with mock.patch.object(rp, "audit_sessions", return_value=([item_paused], fake_stats)):
                buf_inj_hard = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    ["resume_paused.py", "--resume", "--cid", "cid-drift-paused", "--inject-git-delta", "--dry-run", "--json"],
                ):
                    with redirect_stdout(buf_inj_hard):
                        rc_hard = rp.main()
                self.assertEqual(rc_hard, 0)
                hard_data = json.loads(buf_inj_hard.getvalue())
                self.assertEqual(hard_data["skipped"][0]["skipped_reason"], "DRIFTED_WORKTREE")
                self.assertTrue(hard_data["skipped"][0]["hard_block"])

                # 批次 --allow-drift 不可覆寫
                buf_bulk_allow = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    ["resume_paused.py", "--resume", "--allow-drift", "--dry-run", "--json"],
                ):
                    with redirect_stdout(buf_bulk_allow):
                        self.assertEqual(rp.main(), 0)
                self.assertEqual(json.loads(buf_bulk_allow.getvalue())["skipped"][0]["skipped_reason"], "DRIFTED_WORKTREE")

                # 單一 --cid --allow-drift 可覆寫
                buf_one_allow = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    ["resume_paused.py", "--resume", "--cid", "cid-drift-paused", "--allow-drift", "--dry-run", "--json"],
                ):
                    with redirect_stdout(buf_one_allow):
                        self.assertEqual(rp.main(), 0)
                self.assertEqual(len(json.loads(buf_one_allow.getvalue())["resumed"]), 1)

            # 多筆 --cid --allow-drift 不可放行
            item_p2 = rp.SessionAuditItem(
                cid="cid-drift-p2",
                title="Drifted P2",
                project_id="p1",
                project_name="example",
                workspace_path=repo,
                run_state="RUN_STATE_IDLE",
                category="PAUSED_INTERRUPTED",
                reason="mid",
                update_epoch=base_epoch + 10,
                step_count=3,
                incoming_relay={"snapshot_path": snap},
                state_source="structural",
            )
            with mock.patch.object(rp, "audit_sessions", return_value=([item_paused, item_p2], fake_stats)):
                buf_multi_allow = io.StringIO()
                with mock.patch.object(
                    sys,
                    "argv",
                    [
                        "resume_paused.py",
                        "--resume",
                        "--cid",
                        "cid-drift-paused",
                        "--cid",
                        "cid-drift-p2",
                        "--allow-drift",
                        "--allow-worktree-collision",
                        "--dry-run",
                        "--json",
                    ],
                ):
                    with redirect_stdout(buf_multi_allow):
                        self.assertEqual(rp.main(), 0)
                self.assertEqual(len(json.loads(buf_multi_allow.getvalue())["skipped"]), 2)

    def test_mode_b_crash_mtime_rename_and_unborn_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1) Unborn HEAD（0 commits）應安全處理且不誤判 GIT_CHECK_FAILED
            unborn = os.path.join(tmp, "unborn")
            os.makedirs(unborn, exist_ok=True)
            subprocess.run(
                ["git", "init", "-b", "main", unborn],
                check=True,
                env=rg.sanitized_git_env(_GIT_ENV),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            rep_unborn = rg.evaluate_worktree_drift(unborn, pause_epoch=1798300000.0)
            self.assertTrue(rep_unborn.checked)
            self.assertTrue(rep_unborn.ok)
            self.assertEqual(rep_unborn.live_head, "UNBORN_HEAD")

            # 2) 暫停前已存在的 dirty 編輯／rename／未追蹤子目錄不誤報；暫停後修改、子目錄編輯、rename、刪除皆準確攔截
            repo = os.path.join(tmp, "repo")
            base_epoch = 1798300000
            _init_synth_repo(repo, commit_epoch=base_epoch)
            pause_epoch = base_epoch + 100.0

            app = os.path.join(repo, "app.py")
            with open(app, "w", encoding="utf-8") as f:
                f.write("print('pre-pause')\n")
            os.utime(app, (pause_epoch - 5, pause_epoch - 5))
            os.utime(repo, (pause_epoch - 5, pause_epoch - 5))
            rep_pre = rg.evaluate_worktree_drift(repo, pause_epoch=pause_epoch)
            self.assertTrue(rep_pre.ok)

            # 暫停前已存在的未追蹤子目錄與檔案（目錄與檔案 mtime 皆早於 pause）-> ok=True；
            # 暫停後僅修改該子目錄內檔案（不改變外層目錄 mtime）-> -uall 必須攔截
            scratch_dir = os.path.join(repo, "scratch")
            os.makedirs(scratch_dir, exist_ok=True)
            draft_fp = os.path.join(scratch_dir, "draft.txt")
            with open(draft_fp, "w", encoding="utf-8") as f:
                f.write("v1\n")
            os.utime(draft_fp, (pause_epoch - 10, pause_epoch - 10))
            os.utime(scratch_dir, (pause_epoch - 10, pause_epoch - 10))
            os.utime(repo, (pause_epoch - 10, pause_epoch - 10))
            self.assertTrue(rg.evaluate_worktree_drift(repo, pause_epoch=pause_epoch).ok)

            with open(draft_fp, "w", encoding="utf-8") as f:
                f.write("v2-after-pause\n")
            os.utime(draft_fp, (pause_epoch + 15, pause_epoch + 15))
            os.utime(scratch_dir, (pause_epoch - 10, pause_epoch - 10))
            rep_nested_untracked = rg.evaluate_worktree_drift(repo, pause_epoch=pause_epoch)
            self.assertFalse(rep_nested_untracked.ok)
            self.assertIn("WORKTREE_MUTATED_AFTER_PAUSE", rep_nested_untracked.reasons)
            os.remove(draft_fp)
            os.rmdir(scratch_dir)
            os.utime(repo, (pause_epoch - 5, pause_epoch - 5))

            # 暫停前 rename（目錄與目標檔案 mtime 均早於 pause）-> ok=True
            _git(repo, "mv", "app.py", "renamed.py")
            os.utime(os.path.join(repo, "renamed.py"), (pause_epoch - 5, pause_epoch - 5))
            os.utime(repo, (pause_epoch - 5, pause_epoch - 5))
            rep_ren_pre = rg.evaluate_worktree_drift(repo, pause_epoch=pause_epoch)
            self.assertTrue(rep_ren_pre.ok)

            # 暫停後 rename（檔案內容 mtime 維持暫停前，但父目錄命名空間於暫停後變更）-> WORKTREE_MUTATED_AFTER_PAUSE
            _git(repo, "mv", "renamed.py", "renamed_after.py")
            os.utime(os.path.join(repo, "renamed_after.py"), (pause_epoch - 5, pause_epoch - 5))
            os.utime(repo, (pause_epoch + 12, pause_epoch + 12))
            rep_ren_post = rg.evaluate_worktree_drift(repo, pause_epoch=pause_epoch)
            self.assertFalse(rep_ren_post.ok)
            self.assertIn("WORKTREE_MUTATED_AFTER_PAUSE", rep_ren_post.reasons)
            _git(repo, "mv", "renamed_after.py", "renamed.py")
            os.utime(os.path.join(repo, "renamed.py"), (pause_epoch - 5, pause_epoch - 5))
            os.utime(repo, (pause_epoch - 5, pause_epoch - 5))

            # 暫停後新增未追蹤檔案 -> WORKTREE_MUTATED_AFTER_PAUSE
            new_file = os.path.join(repo, "after.txt")
            with open(new_file, "w", encoding="utf-8") as f:
                f.write("changed\n")
            os.utime(new_file, (pause_epoch + 10, pause_epoch + 10))
            rep_untracked = rg.evaluate_worktree_drift(repo, pause_epoch=pause_epoch)
            self.assertFalse(rep_untracked.ok)
            self.assertIn("WORKTREE_MUTATED_AFTER_PAUSE", rep_untracked.reasons)

            # 移除未追蹤並測試暫停後提交 COMMIT_AFTER_PAUSE 與刪除已追蹤檔案（含 rm 與 git rm --cached）
            os.remove(new_file)
            stamp_after = f"{int(pause_epoch) + 30} +0000"
            _git(
                repo,
                "commit",
                "-m",
                "commit after crash",
                env_extra={"GIT_AUTHOR_DATE": stamp_after, "GIT_COMMITTER_DATE": stamp_after},
            )
            os.utime(os.path.join(repo, "renamed.py"), (pause_epoch - 5, pause_epoch - 5))
            rep_commit = rg.evaluate_worktree_drift(repo, pause_epoch=pause_epoch)
            self.assertFalse(rep_commit.ok)
            self.assertTrue(any(r.startswith("COMMIT_AFTER_PAUSE:") for r in rep_commit.reasons))
            delta_prompt = rg.build_drift_delta_prompt(rep_commit)
            self.assertIn("commit after crash", delta_prompt)
            self.assertLessEqual(len(delta_prompt), 1800)

            # 暫停後直接刪除已追蹤檔案（HEAD 未變、無其他修改）-> 必須 fail-closed 標記 WORKTREE_MUTATED_AFTER_PAUSE
            post_commit_pause = int(pause_epoch) + 100.0
            renamed_fp = os.path.join(repo, "renamed.py")
            os.utime(renamed_fp, (post_commit_pause - 10, post_commit_pause - 10))
            os.utime(repo, (post_commit_pause - 10, post_commit_pause - 10))
            self.assertTrue(rg.evaluate_worktree_drift(repo, pause_epoch=post_commit_pause).ok)

            os.remove(renamed_fp)
            os.utime(repo, (post_commit_pause + 10, post_commit_pause + 10))
            rep_deleted = rg.evaluate_worktree_drift(repo, pause_epoch=post_commit_pause)
            self.assertFalse(rep_deleted.ok)
            self.assertIn("WORKTREE_MUTATED_AFTER_PAUSE", rep_deleted.reasons)

            # 還原檔案後測試 git rm --cached（檔案仍留在磁碟且目錄／檔案 mtime 早於 pause，但 index 於暫停後變更）
            _git(repo, "checkout", "--", "renamed.py")
            os.utime(renamed_fp, (post_commit_pause - 10, post_commit_pause - 10))
            os.utime(repo, (post_commit_pause - 10, post_commit_pause - 10))
            _git(repo, "rm", "--cached", "renamed.py")
            git_idx = os.path.join(repo, ".git", "index")
            os.utime(git_idx, (post_commit_pause + 10, post_commit_pause + 10))
            os.utime(renamed_fp, (post_commit_pause - 10, post_commit_pause - 10))
            os.utime(repo, (post_commit_pause - 10, post_commit_pause - 10))
            rep_cached_rm = rg.evaluate_worktree_drift(repo, pause_epoch=post_commit_pause)
            self.assertFalse(rep_cached_rm.ok)
            self.assertIn("WORKTREE_MUTATED_AFTER_PAUSE", rep_cached_rm.reasons)

    def test_inherited_git_env_overrides_are_stripped_in_prod_and_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_a = os.path.join(tmp, "repo-a")
            sha_a = _init_synth_repo(repo_a, commit_epoch=1798300000)
            with open(os.path.join(repo_a, "app.py"), "w", encoding="utf-8") as f:
                f.write("print('dirty-a')\n")

            poisoned_env = {
                "GIT_DIR": os.path.join(repo_a, ".git"),
                "GIT_WORK_TREE": repo_a,
                "GIT_COMMON_DIR": os.path.join(repo_a, ".git"),
                "GIT_INDEX_FILE": os.path.join(repo_a, ".git", "index"),
            }
            repo_b = os.path.join(tmp, "repo-b")
            with mock.patch.dict(os.environ, poisoned_env):
                sha_b = _init_synth_repo(repo_b, commit_epoch=1798300000)
                self.assertTrue(os.path.isdir(os.path.join(repo_b, ".git")))
                # repo_a 未提交修改不可被 _init_synth_repo(repo_b) 誤提交
                self.assertEqual(_git(repo_a, "rev-parse", "HEAD"), sha_a)
                self.assertIn("app.py", _git(repo_a, "status", "--porcelain"))

                snap_b = os.path.join(tmp, "snap-b.md")
                with open(snap_b, "w", encoding="utf-8") as f:
                    f.write(f"- **Base Commit**: `{sha_b}`\n- **Branch**: `main`\n")
                _git(repo_b, "checkout", "-b", "feat/switched")

                # 即使環境中殘留指向 repo_a (仍在 main) 的 GIT_DIR，evaluate_worktree_drift(repo_b) 仍必須偵測到 BRANCH_CHANGED
                rep_b = rg.evaluate_worktree_drift(
                    repo_b,
                    incoming_relay={"snapshot_path": snap_b},
                    pause_epoch=1798300010.0,
                )
            self.assertTrue(rep_b.checked)
            self.assertFalse(rep_b.ok)
            self.assertTrue(rep_b.hard_block)
            self.assertTrue(any(r.startswith("BRANCH_CHANGED:main->feat/switched") for r in rep_b.reasons))

    def test_git_failure_fails_closed_and_scan_skips_drift_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            _init_synth_repo(repo)
            with mock.patch.object(
                rg.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=2.0),
            ):
                rep = rg.evaluate_worktree_drift(repo, pause_epoch=1798300000.0)
            self.assertTrue(rep.checked)
            self.assertFalse(rep.ok)
            self.assertTrue(rep.hard_block)
            self.assertEqual(rep.reasons, ("GIT_CHECK_FAILED:TimeoutExpired",))

            item = rp.SessionAuditItem(
                cid="cid-scan-only",
                title="Scan Only",
                project_id="p1",
                project_name="example",
                workspace_path=repo,
                run_state="RUN_STATE_IDLE",
                category="PAUSED_INTERRUPTED",
                reason="mid",
                update_epoch=1798300000.0,
                step_count=2,
                state_source="structural",
            )
            with mock.patch.object(
                rp,
                "audit_sessions",
                return_value=([item], {"listed": 1, "superseded_skipped": 0, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0}),
            ), mock.patch.object(
                rg,
                "evaluate_worktree_drift",
                side_effect=AssertionError("default --scan must not run git drift check"),
            ):
                buf = io.StringIO()
                with mock.patch.object(sys, "argv", ["resume_paused.py", "--scan", "--json"]):
                    with redirect_stdout(buf):
                        self.assertEqual(rp.main(), 0)


if __name__ == "__main__":
    unittest.main()
