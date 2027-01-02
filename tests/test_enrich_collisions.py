#!/usr/bin/env python3
"""
檔案用途：驗證跨 worktree 同目標 GitHub PR 與同倉庫非主幹功能分支碰撞偵測（Issue #55）及 Fleet SVG 跳脫安全性。
設計邊界：僅依賴 Python 3.9+ 標準函式庫與 tempfile.TemporaryDirectory() 合成 Git 倉庫，零真實路徑、零個資、零外部網路呼叫。
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from typing import Dict, Optional
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SCRIPTS_DIR = os.path.join(_REPO_ROOT, "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import radar_enrich as re_enrich  # noqa: E402
import radar_guardrails as rg  # noqa: E402
import resume_paused as rp  # noqa: E402

_SYNTH_GIT_ENV: Dict[str, str] = {
    "GIT_AUTHOR_NAME": "Synthetic Tester",
    "GIT_AUTHOR_EMAIL": "tester@example.com",
    "GIT_COMMITTER_NAME": "Synthetic Tester",
    "GIT_COMMITTER_EMAIL": "tester@example.com",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
}


def _git(repo_dir: str, *args: str, extra_env: Optional[Dict[str, str]] = None) -> str:
    """在隔離環境下執行合成測試用 git 命令，阻斷開發者全域 gitconfig、範本目錄與全域 hooksPath。"""
    merged_env = dict(_SYNTH_GIT_ENV)
    if extra_env:
        merged_env.update(extra_env)
    env = rg.sanitized_git_env(merged_env)
    proc = subprocess.run(
        [
            "git",
            "-c",
            f"core.hooksPath={os.devnull}",
            "-c",
            "init.templateDir=",
            "-c",
            "commit.gpgsign=false",
            "-C",
            repo_dir,
            *args,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        check=True,
    )
    return proc.stdout.strip()


def _init_synth_repo(repo_dir: str, *, branch: str = "main", remote_url: str = "") -> str:
    """建立含初始提交的合成 Git 倉庫，供跨 worktree 與跨 clone 分支碰撞測試共用。"""
    os.makedirs(repo_dir, exist_ok=True)
    _git(repo_dir, "init", "-b", branch)
    _git(repo_dir, "config", "commit.gpgsign", "false")
    with open(os.path.join(repo_dir, "README.md"), "w", encoding="utf-8") as f:
        f.write("# synthetic repo\n")
    _git(repo_dir, "add", "README.md")
    _git(repo_dir, "commit", "-m", "initial synthetic commit")
    if remote_url:
        _git(repo_dir, "remote", "add", "origin", remote_url)
    return _git(repo_dir, "rev-parse", "HEAD")


def _make_item(
    cid: str,
    *,
    category: str = "PAUSED_INTERRUPTED",
    project_id: str = "proj-synth-1",
    project_name: str = "synth-demo",
    workspace_path: str = "",
    title: str = "Synthetic Session",
    reason: str = "synthetic pause",
    last_user_text: str = "",
    last_reply_tail: str = "",
) -> rp.SessionAuditItem:
    return rp.SessionAuditItem(
        cid=cid,
        title=title,
        project_id=project_id,
        project_name=project_name,
        workspace_path=workspace_path,
        run_state="RUN_STATE_RUNNING" if category == "RUNNING" else "RUN_STATE_IDLE",
        category=category,
        reason=reason,
        update_epoch=1798280000.0,
        step_count=3,
        last_user_text=last_user_text,
        last_reply_tail=last_reply_tail,
    )


class EnrichCrossWorktreeCollisionTests(unittest.TestCase):
    def test_extract_target_pr_canonicalization_and_zero_subprocess_without_reviewlatch(self) -> None:
        self.assertEqual(
            re_enrich.extract_target_pr("Check https://github.com/Example/Demo/pull/024", ""),
            ("example/demo#24", "Example", "Demo", 24),
        )
        # 對話中先後提及多筆 PR 時，必須以最後出現的目標 PR 為準
        self.assertEqual(
            re_enrich.extract_target_pr(
                "Supersedes https://github.com/Example/Demo/pull/11",
                "Now working on https://github.com/Example/Demo/pull/42",
            ),
            ("example/demo#42", "Example", "Demo", 42),
        )
        self.assertIsNone(re_enrich.extract_target_pr("https://github.com/example/demo/pull/000", ""))
        self.assertIsNone(re_enrich.extract_target_pr("https://github.com/example/demo/issues/24", ""))
        # 防禦超大位數整數轉換（Python 3.11+ int_max_str_digits ValueError）
        huge_digits = "9" * 6000
        self.assertIsNone(re_enrich.extract_target_pr(f"https://github.com/example/demo/pull/{huge_digits}", ""))

        # with_reviewlatch=False 且無 workspace_path 時，擷取 target_pr 與碰撞偵測必須為 0 外部子行程呼叫
        it_a = _make_item(
            "syn-pr-zero-a",
            category="RUNNING",
            last_user_text="Fix review on https://github.com/Example/Demo/pull/24",
        )
        it_b = _make_item(
            "syn-pr-zero-b",
            category="PAUSED_INTERRUPTED",
            last_reply_tail="Updated https://github.com/example/demo/pull/024",
        )
        with tempfile.TemporaryDirectory() as anc, mock.patch.object(
            re_enrich, "_run_readonly_cmd"
        ) as mocked_cmd:
            out = re_enrich.enrich_sessions([it_a, it_b], anchor_root=anc, with_reviewlatch=False)
            mocked_cmd.assert_not_called()

        self.assertEqual(out["syn-pr-zero-a"]["target_pr"], "example/demo#24")
        self.assertEqual(out["syn-pr-zero-b"]["target_pr"], "example/demo#24")
        self.assertTrue(out["syn-pr-zero-a"]["pr_collision"])
        self.assertEqual(out["syn-pr-zero-a"]["pr_collision_cids"], ["syn-pr-zero-b"])
        self.assertTrue(it_a.enrichment["pr_collision"])
        self.assertEqual(it_b.enrichment["pr_collision_cids"], ["syn-pr-zero-a"])

    def test_cross_worktree_pr_collision_and_done_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt_a = os.path.join(tmp, "syn-wt-a")
            wt_b = os.path.join(tmp, "syn-wt-b")
            wt_c = os.path.join(tmp, "syn-wt-c")
            anc = os.path.join(tmp, "anchors")
            for p in (wt_a, wt_b, wt_c, anc):
                os.makedirs(p, exist_ok=True)

            s_a = _make_item(
                "syn-cid-alpha",
                category="RUNNING",
                workspace_path=wt_a,
                last_user_text="Address comments on https://github.com/Example/Demo/pull/24",
            )
            s_b = _make_item(
                "syn-cid-bravo",
                category="WAITING_USER",
                workspace_path=wt_b,
                last_reply_tail="Pushed fix to https://github.com/example/demo/pull/024",
            )
            s_other_pr = _make_item(
                "syn-cid-charlie",
                category="PAUSED_UNSTARTED",
                workspace_path=wt_c,
                last_reply_tail="Tracking https://github.com/example/demo/pull/25",
            )

            res = re_enrich.enrich_sessions([s_a, s_b, s_other_pr], anchor_root=anc, with_reviewlatch=False)
            self.assertEqual(res["syn-cid-alpha"]["target_pr"], "example/demo#24")
            self.assertEqual(res["syn-cid-bravo"]["target_pr"], "example/demo#24")
            self.assertTrue(res["syn-cid-alpha"]["pr_collision"])
            self.assertTrue(res["syn-cid-bravo"]["pr_collision"])
            self.assertEqual(res["syn-cid-alpha"]["pr_collision_cids"], ["syn-cid-bravo"])
            self.assertEqual(res["syn-cid-bravo"]["pr_collision_cids"], ["syn-cid-alpha"])
            self.assertEqual(res["syn-cid-charlie"]["target_pr"], "example/demo#25")
            self.assertNotIn("pr_collision", res["syn-cid-charlie"])
            self.assertNotIn("pr_collision_cids", res["syn-cid-charlie"])

            # 已完成（DONE）的歷史對話即使曾指向同一 PR，亦不得與活躍對話觸發假衝突
            s_done = _make_item(
                "syn-cid-done",
                category="DONE",
                workspace_path=wt_b,
                last_reply_tail="Merged https://github.com/example/demo/pull/024",
            )
            res_done = re_enrich.enrich_sessions([s_a, s_done], anchor_root=anc, with_reviewlatch=False)
            self.assertEqual(res_done["syn-cid-alpha"]["target_pr"], "example/demo#24")
            self.assertEqual(res_done["syn-cid-done"]["target_pr"], "example/demo#24")
            self.assertNotIn("pr_collision", res_done["syn-cid-alpha"])
            self.assertNotIn("pr_collision", res_done["syn-cid-done"])
            self.assertNotIn("pr_collision", s_a.enrichment)

    def test_cross_worktree_feature_branch_collision_linked_worktrees_and_trunk_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            anc = os.path.join(tmp, "anchors")
            os.makedirs(anc, exist_ok=True)
            repo_main = os.path.join(tmp, "repo-primary")
            _init_synth_repo(repo_main, branch="main")
            _git(repo_main, "checkout", "-b", "feat/x")

            # 建立共用同一 .git common-dir 的連結 worktree 並強制檢出相同功能分支 feat/x
            wt_linked = os.path.join(tmp, "wt-linked-feat")
            _git(repo_main, "worktree", "add", "--force", wt_linked, "feat/x")

            it_1 = _make_item(
                "syn-br-1",
                category="RUNNING",
                project_id="proj-a",
                workspace_path=repo_main,
            )
            it_2 = _make_item(
                "syn-br-2",
                category="PAUSED_INTERRUPTED",
                project_id="proj-b",
                workspace_path=wt_linked,
            )
            res = re_enrich.enrich_sessions([it_1, it_2], anchor_root=anc)
            self.assertEqual(res["syn-br-1"]["git_branch"], "feat/x")
            self.assertEqual(res["syn-br-2"]["git_branch"], "feat/x")
            self.assertTrue(res["syn-br-1"]["branch_collision"])
            self.assertTrue(res["syn-br-2"]["branch_collision"])
            self.assertEqual(res["syn-br-1"]["branch_collision_cids"], ["syn-br-2"])
            self.assertEqual(res["syn-br-2"]["branch_collision_cids"], ["syn-br-1"])
            # 內部倉庫範疇鍵不得外洩原始本機路徑至對外 enrichment dict
            self.assertNotIn("_git_repo_scope", res["syn-br-1"])

            # DONE 對話不得與活躍功能分支工作區產生碰撞
            it_2_done = _make_item(
                "syn-br-2-done",
                category="DONE",
                project_id="proj-b",
                workspace_path=wt_linked,
            )
            res_done = re_enrich.enrich_sessions([it_1, it_2_done], anchor_root=anc)
            self.assertNotIn("branch_collision", res_done["syn-br-1"])
            self.assertNotIn("branch_collision", res_done["syn-br-2-done"])

            # 主幹分支（main / develop）與 detached HEAD 不得觸發 branch_collision
            for trunk_br in ("main", "develop"):
                if trunk_br != "main":
                    _git(repo_main, "checkout", "-B", trunk_br)
                else:
                    _git(repo_main, "checkout", "--ignore-other-worktrees", "main")
                _git(wt_linked, "checkout", "--ignore-other-worktrees", trunk_br)
                res_trunk = re_enrich.enrich_sessions([it_1, it_2], anchor_root=anc)
                self.assertEqual(res_trunk["syn-br-1"]["git_branch"], trunk_br)
                self.assertNotIn("branch_collision", res_trunk["syn-br-1"])
                self.assertNotIn("branch_collision", res_trunk["syn-br-2"])

            _git(repo_main, "checkout", "--detach", "HEAD")
            _git(wt_linked, "checkout", "--detach", "HEAD")
            res_detached = re_enrich.enrich_sessions([it_1, it_2], anchor_root=anc)
            self.assertEqual(res_detached["syn-br-1"]["git_branch"], "HEAD")
            self.assertNotIn("branch_collision", res_detached["syn-br-1"])
            self.assertNotIn("branch_collision", res_detached["syn-br-2"])

    def test_cross_clone_remote_scope_and_different_repo_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            anc = os.path.join(tmp, "anchors")
            os.makedirs(anc, exist_ok=True)

            # 兩個獨立 clone 分別使用 HTTPS（含合成 token）與 SSH 指向同一遠端倉庫且停在同一功能分支 -> 應偵測碰撞且不外洩 token
            clone_https = os.path.join(tmp, "clone-https")
            clone_ssh = os.path.join(tmp, "clone-ssh")
            _init_synth_repo(
                clone_https,
                branch="main",
                remote_url="https://x-synth-user:synth-token@github.com/Example/Demo.git",
            )
            _init_synth_repo(
                clone_ssh,
                branch="main",
                remote_url="git@github.com:example/demo.git",
            )
            _git(clone_https, "checkout", "-b", "feat/shared-topic")
            _git(clone_ssh, "checkout", "-b", "feat/shared-topic")

            c1 = _make_item("syn-clone-1", category="PAUSED_UNSTARTED", project_id="p-https", workspace_path=clone_https)
            c2 = _make_item("syn-clone-2", category="BLOCKED_GATE", project_id="p-ssh", workspace_path=clone_ssh)
            res_clones = re_enrich.enrich_sessions([c1, c2], anchor_root=anc)
            self.assertTrue(res_clones["syn-clone-1"]["branch_collision"])
            self.assertEqual(res_clones["syn-clone-1"]["branch_collision_cids"], ["syn-clone-2"])
            self.assertNotIn("synth-token", repr(res_clones))

            # 不同倉庫（即使同名分支 feat/x 且共用相同 project_id）亦不得誤判為分支碰撞
            repo_other_local = os.path.join(tmp, "repo-other-local")
            repo_third_local = os.path.join(tmp, "repo-third-local")
            _init_synth_repo(repo_other_local, branch="main")
            _init_synth_repo(repo_third_local, branch="main")
            _git(repo_other_local, "checkout", "-b", "feat/x")
            _git(repo_third_local, "checkout", "-b", "feat/x")

            d1 = _make_item("syn-diff-1", category="RUNNING", project_id="proj-same", workspace_path=repo_other_local)
            d2 = _make_item("syn-diff-2", category="PAUSED_INTERRUPTED", project_id="proj-same", workspace_path=repo_third_local)
            res_diff = re_enrich.enrich_sessions([d1, d2], anchor_root=anc)
            self.assertEqual(res_diff["syn-diff-1"]["git_branch"], "feat/x")
            self.assertEqual(res_diff["syn-diff-2"]["git_branch"], "feat/x")
            self.assertNotIn("branch_collision", res_diff["syn-diff-1"])
            self.assertNotIn("branch_collision", res_diff["syn-diff-2"])

            # 當外部 git 探測未回傳 _git_repo_scope 時，必須平順退回以 project_id 作為倉庫範疇鍵
            wt_stub_1 = os.path.join(tmp, "wt-stub-1")
            wt_stub_2 = os.path.join(tmp, "wt-stub-2")
            os.makedirs(wt_stub_1, exist_ok=True)
            os.makedirs(wt_stub_2, exist_ok=True)
            fb_1 = _make_item("syn-fb-1", category="RUNNING", project_id="proj-fallback", workspace_path=wt_stub_1)
            fb_2 = _make_item("syn-fb-2", category="WAITING_USER", project_id="proj-fallback", workspace_path=wt_stub_2)
            fb_3 = _make_item("syn-fb-3", category="WAITING_USER", project_id="proj-other", workspace_path=wt_stub_2)
            with mock.patch.object(re_enrich, "_probe_git_worktree", return_value={"git_branch": "feat/fallback"}):
                res_fb = re_enrich.enrich_sessions([fb_1, fb_2, fb_3], anchor_root=anc)
            self.assertTrue(res_fb["syn-fb-1"]["branch_collision"])
            self.assertEqual(res_fb["syn-fb-1"]["branch_collision_cids"], ["syn-fb-2"])
            self.assertNotIn("branch_collision", res_fb["syn-fb-3"])

    def test_render_fleet_svg_collision_badges_and_adversarial_xml_parsing(self) -> None:
        adv_cid_a = "a1<&>\"'\x00\x08\ud800"
        adv_cid_b = "b2</script>\ufffe\uffff"
        it_a = _make_item(
            adv_cid_a,
            category="RUNNING",
            title="Fix <script>alert(1)</script> & \x07\ud800\uffff PR",
            reason="editing & <pushing>\x00",
        )
        it_b = _make_item(
            adv_cid_b,
            category="PAUSED_INTERRUPTED",
            title="Parallel branch & PR worker",
            reason="paused on same PR/branch",
        )
        it_a.enrichment = {
            "git_branch": "feat/<adv>&\"\x08\ud800",
            "target_pr": "example/demo#24",
            "pr_collision": True,
            "pr_collision_cids": [adv_cid_b],
            "branch_collision": True,
            "branch_collision_cids": [adv_cid_b],
        }
        it_b.enrichment = {
            "git_branch": "feat/<adv>&\"\x08\ud800",
            "target_pr": "example/demo#24",
            "pr_collision": True,
            "pr_collision_cids": [adv_cid_a],
            "branch_collision": True,
            "branch_collision_cids": [adv_cid_a],
        }

        svg = re_enrich.render_fleet_svg([it_a, it_b], {"listed": 2, "superseded_skipped": 0}, 12.4)
        # 驗證 UTF-8 編碼無孤立代理項錯誤，且嚴格通過標準 XML 解析器驗證
        encoded = svg.encode("utf-8")
        self.assertGreater(len(encoded), 100)
        root = ET.fromstring(svg)
        self.assertTrue(root.tag.endswith("svg"))
        self.assertNotIn("<script>", svg)
        self.assertIn("Worktree Conflicts", svg)
        self.assertIn("2 flagged", svg)
        self.assertIn("PR_COLLISION#24:", svg)
        self.assertIn("BRANCH_COLLISION:", svg)

    def test_malformed_ipv6_remote_fallback_case_folding_and_cid_dedup(self) -> None:
        # 損壞的括號/IPv6 URL（https://[invalid/... 與 file://[invalid/...）不得拋出 ValueError，必須退回 --git-common-dir
        self.assertEqual(re_enrich._normalize_remote_url("https://[invalid/org/repo.git"), "")
        self.assertEqual(re_enrich._normalize_remote_url("file://[invalid/repo.git"), "")

        with tempfile.TemporaryDirectory() as tmp:
            anc = os.path.join(tmp, "anchors")
            os.makedirs(anc, exist_ok=True)

            for idx, bad_remote in enumerate(("https://[invalid/org/repo.git", "file://[invalid/repo.git")):
                repo_bad = os.path.join(tmp, f"repo-bad-{idx}")
                wt_bad = os.path.join(tmp, f"wt-bad-{idx}")
                _init_synth_repo(repo_bad, branch="main", remote_url=bad_remote)
                _git(repo_bad, "checkout", "-b", "feat/ipv6-fallback")
                _git(repo_bad, "worktree", "add", "--force", wt_bad, "feat/ipv6-fallback")

                b1 = _make_item(f"syn-bad-{idx}-a", category="RUNNING", workspace_path=repo_bad)
                b2 = _make_item(f"syn-bad-{idx}-b", category="PAUSED_INTERRUPTED", workspace_path=wt_bad)
                res_bad = re_enrich.enrich_sessions([b1, b2], anchor_root=anc)
                self.assertTrue(res_bad[f"syn-bad-{idx}-a"]["branch_collision"])
                self.assertEqual(res_bad[f"syn-bad-{idx}-a"]["branch_collision_cids"], [f"syn-bad-{idx}-b"])

                # 同 CID 僅大小寫不同的重複紀錄不得與自身發生 PR 或分支假碰撞
                dup_upper = _make_item(
                    "Syn-Same-Cid",
                    category="RUNNING",
                    workspace_path=repo_bad,
                    last_user_text="https://github.com/example/demo/pull/99",
                )
                dup_lower = _make_item(
                    "syn-same-cid",
                    category="PAUSED_INTERRUPTED",
                    workspace_path=wt_bad,
                    last_reply_tail="https://github.com/Example/Demo/pull/099",
                )
                res_self = re_enrich.enrich_sessions([dup_upper, dup_lower], anchor_root=anc)
                self.assertNotIn("pr_collision", res_self["Syn-Same-Cid"])
                self.assertNotIn("branch_collision", res_self["Syn-Same-Cid"])
                self.assertNotIn("pr_collision", dup_upper.enrichment)
                self.assertNotIn("branch_collision", dup_lower.enrichment)

            # macOS / Windows 不區分大小寫檔案系統下，本機路徑範疇鍵必須折疊大小寫以對齊同一倉庫
            with mock.patch.object(re_enrich.sys, "platform", "darwin"), mock.patch.object(
                re_enrich.rg, "normalize_worktree_key", side_effect=lambda p: p
            ):
                self.assertEqual(
                    re_enrich._normalize_remote_url("/Tmp/Synth/Origin.git"),
                    re_enrich._normalize_remote_url("/tmp/synth/origin.git"),
                )

    def test_distinct_local_bare_repos_scheme_ports_case_sensitive_hosts_and_project_filter(self) -> None:
        # 1. 協定對應預設埠與非預設埠：ssh:// 僅消去 :22（保留 :443），https:// 僅消去 :443（保留 :8443）
        self.assertEqual(
            re_enrich._normalize_remote_url("ssh://git@example.invalid:22/team/repo.git"),
            re_enrich._normalize_remote_url("ssh://git@example.invalid/team/repo.git"),
        )
        self.assertNotEqual(
            re_enrich._normalize_remote_url("ssh://git@example.invalid:443/team/repo.git"),
            re_enrich._normalize_remote_url("ssh://git@example.invalid/team/repo.git"),
        )
        self.assertEqual(
            re_enrich._normalize_remote_url("https://github.com:443/Example/Demo.git"),
            re_enrich._normalize_remote_url("ssh://git@github.com:22/example/demo.git"),
        )

        # 2. 自建區分大小寫的 Git/SSH 伺服器必須保留路徑大小寫，而已知不區分大小寫主機（如 GitHub）仍折疊對齊
        self.assertNotEqual(
            re_enrich._normalize_remote_url("ssh://git@git.example.invalid/Team/Repo.git"),
            re_enrich._normalize_remote_url("ssh://git@git.example.invalid/team/repo.git"),
        )
        self.assertNotEqual(
            re_enrich._normalize_remote_url("git@git.example.invalid:Team/Repo.git"),
            re_enrich._normalize_remote_url("git@git.example.invalid:team/repo.git"),
        )

        with tempfile.TemporaryDirectory() as tmp:
            anc = os.path.join(tmp, "anchors")
            os.makedirs(anc, exist_ok=True)

            # 3. 即使外部環境設有拒絕提交的全域 pre-commit hook，合成倉庫初始化仍須完全隔離成功
            bad_hooks = os.path.join(tmp, "reject-hooks")
            os.makedirs(bad_hooks, exist_ok=True)
            hook_script = os.path.join(bad_hooks, "pre-commit")
            with open(hook_script, "w", encoding="utf-8") as hf:
                hf.write("#!/bin/sh\nexit 1\n")
            os.chmod(hook_script, 0o755)
            bad_cfg = os.path.join(tmp, "bad-global.gitconfig")
            with open(bad_cfg, "w", encoding="utf-8") as cf:
                cf.write(f"[core]\n\thooksPath = {bad_hooks}\n")
            with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": bad_cfg}, clear=False):
                hook_safe_repo = os.path.join(tmp, "hook-safe-repo")
                self.assertTrue(_init_synth_repo(hook_safe_repo))

            # 4. 本機裸倉 origin 與 origin.git 為兩個獨立倉庫，不得誤判為分支碰撞；但指向同一工作樹 /.git 仍須對齊
            bare_a = os.path.join(tmp, "origin")
            bare_b = os.path.join(tmp, "origin.git")
            _git(tmp, "init", "--bare", bare_a)
            _git(tmp, "init", "--bare", bare_b)

            client_a = os.path.join(tmp, "client-a")
            client_b = os.path.join(tmp, "client-b")
            _init_synth_repo(client_a, branch="main", remote_url=bare_a)
            _init_synth_repo(client_b, branch="main", remote_url=bare_b)
            _git(client_a, "checkout", "-b", "feat/topic")
            _git(client_b, "checkout", "-b", "feat/topic")

            item_bare_a = _make_item("syn-local-bare-a", category="RUNNING", workspace_path=client_a)
            item_bare_b = _make_item("syn-local-bare-b", category="PAUSED_INTERRUPTED", workspace_path=client_b)
            res_bares = re_enrich.enrich_sessions([item_bare_a, item_bare_b], anchor_root=anc)
            self.assertNotIn("branch_collision", res_bares["syn-local-bare-a"])
            self.assertNotIn("branch_collision", res_bares["syn-local-bare-b"])

            # 同一非裸倉庫以 /repo 與 /repo/.git 作為 origin 時，仍須視為同一倉庫並偵測分支碰撞
            non_bare_src = os.path.join(tmp, "shared-src")
            _init_synth_repo(non_bare_src, branch="main")
            clone_plain = os.path.join(tmp, "clone-plain")
            clone_dotgit = os.path.join(tmp, "clone-dotgit")
            _init_synth_repo(clone_plain, branch="main", remote_url=non_bare_src)
            _init_synth_repo(clone_dotgit, branch="main", remote_url=os.path.join(non_bare_src, ".git"))
            _git(clone_plain, "checkout", "-b", "feat/same-src")
            _git(clone_dotgit, "checkout", "-b", "feat/same-src")
            item_plain = _make_item("syn-plain", category="RUNNING", workspace_path=clone_plain)
            item_dotgit = _make_item("syn-dotgit", category="WAITING_USER", workspace_path=clone_dotgit)
            res_same_local = re_enrich.enrich_sessions([item_plain, item_dotgit], anchor_root=anc)
            self.assertTrue(res_same_local["syn-plain"]["branch_collision"])
            self.assertEqual(res_same_local["syn-plain"]["branch_collision_cids"], ["syn-dotgit"])

            # 5. --project 篩選：碰撞同儕位於被篩選排除的其他專案時仍須標註 PR／分支碰撞，且不得對排除專案呼叫 ReviewLatch
            proj_alpha_wt = os.path.join(tmp, "alpha-clone")
            proj_beta_wt = os.path.join(tmp, "beta-clone")
            _init_synth_repo(proj_alpha_wt, branch="main", remote_url="https://github.com/example/shared.git")
            _init_synth_repo(proj_beta_wt, branch="main", remote_url="git@github.com:example/shared.git")
            _git(proj_alpha_wt, "checkout", "-b", "feat/cross-proj")
            _git(proj_beta_wt, "checkout", "-b", "feat/cross-proj")

            it_alpha = _make_item(
                "syn-proj-alpha",
                category="PAUSED_INTERRUPTED",
                project_id="id-alpha",
                project_name="alpha-app",
                workspace_path=proj_alpha_wt,
                last_user_text="Working on https://github.com/example/shared/pull/77",
            )
            it_beta = _make_item(
                "syn-proj-beta",
                category="RUNNING",
                project_id="id-beta",
                project_name="beta-worker",
                workspace_path=proj_beta_wt,
                last_reply_tail="Also touching https://github.com/Example/Shared/pull/077",
            )
            all_sessions = [it_alpha, it_beta]
            filtered_sessions = rp.filter_projects(all_sessions, ["alpha-app"])
            self.assertEqual([x.cid for x in filtered_sessions], ["syn-proj-alpha"])

            with mock.patch.object(re_enrich, "_probe_reviewlatch", return_value={"pr_number": 77, "pr_ready": False}) as rl_mock:
                res_filtered = re_enrich.enrich_sessions(
                    filtered_sessions,
                    anchor_root=anc,
                    with_reviewlatch=True,
                    peer_items=all_sessions,
                )
            # ReviewLatch 僅對篩選後的 alpha-app 呼叫 1 次，但跨專案同儕 syn-proj-beta 的 PR 與分支碰撞皆完整保留
            self.assertEqual(rl_mock.call_count, 1)
            self.assertEqual(list(res_filtered.keys()), ["syn-proj-alpha"])
            self.assertTrue(res_filtered["syn-proj-alpha"]["pr_collision"])
            self.assertEqual(res_filtered["syn-proj-alpha"]["pr_collision_cids"], ["syn-proj-beta"])
            self.assertTrue(res_filtered["syn-proj-alpha"]["branch_collision"])
            self.assertEqual(res_filtered["syn-proj-alpha"]["branch_collision_cids"], ["syn-proj-beta"])

            # 6. 無 origin 的本機來源倉（--git-common-dir -> /src/.git）與其本機 clone（origin -> /src）停在同功能分支時須一致對齊
            local_source = os.path.join(tmp, "local-no-origin-src")
            _init_synth_repo(local_source, branch="main")
            local_clone = os.path.join(tmp, "local-direct-clone")
            _git(tmp, "clone", local_source, local_clone)
            _git(local_source, "checkout", "-b", "feat/shared-local")
            _git(local_clone, "checkout", "-b", "feat/shared-local")

            it_src = _make_item("syn-local-src", category="RUNNING", project_id="p-src", workspace_path=local_source)
            it_cln = _make_item("syn-local-cln", category="PAUSED_INTERRUPTED", project_id="p-cln", workspace_path=local_clone)
            res_src_clone = re_enrich.enrich_sessions([it_src, it_cln], anchor_root=anc)
            self.assertTrue(res_src_clone["syn-local-src"]["branch_collision"])
            self.assertEqual(res_src_clone["syn-local-src"]["branch_collision_cids"], ["syn-local-cln"])
            self.assertTrue(res_src_clone["syn-local-cln"]["branch_collision"])
            self.assertEqual(res_src_clone["syn-local-cln"]["branch_collision_cids"], ["syn-local-src"])

            # 7. 損壞的 workspace_path（如 file://[invalid/repo）無論出現在主清單或 peer_items，皆不得拋出 ValueError，且保留純文字 PR 碰撞
            it_valid_sel = _make_item(
                "syn-mal-sel",
                category="PAUSED_UNSTARTED",
                project_name="sel-proj",
                workspace_path="file://[invalid/selected",
                last_user_text="Review https://github.com/example/shared/pull/88",
            )
            it_mal_peer = _make_item(
                "syn-mal-peer",
                category="WAITING_USER",
                project_name="other-proj",
                workspace_path="file://[invalid/excluded-peer",
                last_reply_tail="Editing https://github.com/Example/Shared/pull/088",
            )
            res_mal_peer = re_enrich.enrich_sessions(
                [it_valid_sel],
                anchor_root=anc,
                peer_items=[it_valid_sel, it_mal_peer],
            )
            self.assertTrue(res_mal_peer["syn-mal-sel"]["pr_collision"])
            self.assertEqual(res_mal_peer["syn-mal-sel"]["pr_collision_cids"], ["syn-mal-peer"])

            # 驗證完整 CLI --scan --enrich --project --json（含 annotate_worktree_conflicts）面對損壞 file://[invalid/... 亦不崩潰
            import contextlib
            import io
            import json as _json

            cli_buf = io.StringIO()
            with mock.patch.dict(os.environ, {"HOME": tmp}, clear=False), mock.patch.object(
                rp, "audit_sessions", return_value=([it_valid_sel, it_mal_peer], {"listed": 2, "superseded_skipped": 0})
            ), contextlib.redirect_stdout(cli_buf):
                rc_cli = rp.main(["--scan", "--enrich", "--dry-run", "--project", "sel-proj", "--json"])
            self.assertEqual(rc_cli, 0)
            cli_payload = _json.loads(cli_buf.getvalue())
            self.assertEqual(len(cli_payload["sessions"]), 1)
            self.assertEqual(cli_payload["sessions"][0]["cid"], "syn-mal-sel")
            self.assertTrue(cli_payload["sessions"][0]["enrichment"]["pr_collision"])
            self.assertEqual(cli_payload["sessions"][0]["enrichment"]["pr_collision_cids"], ["syn-mal-peer"])

        # 8. Windows 反斜線與大小寫變體（C:\repo\src\.GIT vs C:\repo\src）於 win32 下必須收斂為同一 local: 範疇鍵
        with mock.patch.object(re_enrich.sys, "platform", "win32"), mock.patch.object(
            re_enrich, "_safe_worktree_key", side_effect=lambda p: p
        ):
            self.assertEqual(
                re_enrich._canonical_local_repo_scope(r"C:\Synth\Repo\.GIT\\"),
                re_enrich._canonical_local_repo_scope(r"c:\synth\repo"),
            )


if __name__ == "__main__":
    unittest.main()
