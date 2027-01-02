#!/usr/bin/env python3
"""
檔案用途：驗證核心子系統（radar_text_hygiene、radar_rpc、radar_transcript）拆檔後的無環依賴、100% 符號相容匯出、monkeypatch 攔截不變量與 standalone 安裝完整性。
設計邊界：僅使用 Python 3.9+ 標準函式庫、tempfile.TemporaryDirectory() 與 example/synth 合成假資料，零真實路徑與零網路連線。
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SCRIPTS_DIR = os.path.join(_REPO_ROOT, "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import radar_rpc  # noqa: E402
import radar_text_hygiene  # noqa: E402
import radar_transcript  # noqa: E402
import resume_paused as rp  # noqa: E402


def _collect_defined_top_symbols(py_path: str) -> set[str]:
    """以 AST 蒐集模組頂層定義的函式、類別與常數名稱，防止新增符號漏列 __all__ 或漏匯出。"""
    with open(py_path, "r", encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=py_path)
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    names.discard("__all__")
    names.discard("_SCRIPT_DIR")
    return names


def _collect_imported_modules(py_path: str) -> set[str]:
    """以 AST 擷取模組內所有匯入的頂層套件名稱，驗證無循環匯入與零第三方依賴。"""
    with open(py_path, "r", encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=py_path)
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mods.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    return mods


class ModuleReexportsAndCompatibilityTests(unittest.TestCase):
    def test_acyclic_dependency_graph_and_stdlib_only(self) -> None:
        hygiene_imports = _collect_imported_modules(os.path.join(_SCRIPTS_DIR, "radar_text_hygiene.py"))
        rpc_imports = _collect_imported_modules(os.path.join(_SCRIPTS_DIR, "radar_rpc.py"))
        transcript_imports = _collect_imported_modules(os.path.join(_SCRIPTS_DIR, "radar_transcript.py"))

        internal = {
            "resume_paused",
            "radar_text_hygiene",
            "radar_rpc",
            "radar_transcript",
            "radar_guardrails",
            "radar_enrich",
            "auto_archive_hook",
            "hook_adapter",
        }
        # 葉節點模組不得反向匯入任何內部模組，杜絕循環依賴風險
        self.assertEqual(hygiene_imports & internal, set())
        self.assertEqual(rpc_imports & internal, set())
        # transcript 模組僅允許依賴下層 radar_rpc 與 radar_text_hygiene，禁止匯入 resume_paused
        self.assertEqual(transcript_imports & internal, {"radar_rpc", "radar_text_hygiene"})

        stdlib_names = set(getattr(sys, "stdlib_module_names", ()))
        if stdlib_names:
            for mod_set in (hygiene_imports, rpc_imports, transcript_imports):
                external = mod_set - internal - stdlib_names - {"__future__"}
                self.assertEqual(external, set())

    def test_all_public_and_underscore_symbols_reexported_identically(self) -> None:
        expected_text_hygiene = {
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
        }
        expected_rpc = {
            "MAX_RPC_BYTES",
            "LoopbackRpcError",
            "_NoRedirectHandler",
            "validate_loopback_url",
            "call_conversation_rpc",
            "_as_dict",
            "_optional_dict",
            "_validated_run_state",
            "_as_str_list",
            "_parse_nonneg_int",
            "parse_iso_epoch",
            "_finite_epoch",
        }
        expected_transcript = {
            "load_projects_map",
            "AnchorLineageStore",
            "load_anchor_store",
            "TranscriptSummary",
            "inspect_transcript",
            "extract_user_request_body",
            "_ANCHOR_TRUNCATED_SENTINEL",
            "_SEC5_COUNT_WORDS",
            "_SEC5_HEADING_RE",
            "extract_anchor_section5",
            "classify_anchor_section5",
            "read_anchor_section5",
        }

        cases = [
            ("radar_text_hygiene.py", radar_text_hygiene, expected_text_hygiene),
            ("radar_rpc.py", radar_rpc, expected_rpc),
            ("radar_transcript.py", radar_transcript, expected_transcript),
        ]
        for filename, mod, required_symbols in cases:
            defined = _collect_defined_top_symbols(os.path.join(_SCRIPTS_DIR, filename))
            self.assertTrue(required_symbols.issubset(defined), f"Missing required in {filename}: {required_symbols - defined}")
            self.assertEqual(set(mod.__all__), defined, f"__all__ drift in {filename}")
            for sym in defined:
                self.assertTrue(hasattr(rp, sym), f"resume_paused missing re-export: {sym} from {filename}")
                self.assertIs(
                    getattr(rp, sym),
                    getattr(mod, sym),
                    f"Identity mismatch for {sym} between resume_paused and {filename}",
                )

    def test_monkeypatch_call_conversation_rpc_intercepts_all_callers(self) -> None:
        """驗證 patch.object(rp, 'call_conversation_rpc')、字串路徑 patch 與 rpc_fn 注入皆可攔截所有 RPC 呼叫端。"""
        with tempfile.TemporaryDirectory() as tmp:
            brain_dir = os.path.join(tmp, "brain")
            anc_dir = os.path.join(tmp, "anchors")
            relays_dir = os.path.join(anc_dir, ".relays")
            os.makedirs(relays_dir, exist_ok=True)

            parent_cid = "synth-parent-0001"
            child_cid = "synth-child-0002"
            now = 1798300000.0
            skey = rp.session_key_for_cid(parent_cid)
            with open(os.path.join(relays_dir, f"relay-{skey}.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source_cid": parent_cid,
                        "spawned_cid": child_cid,
                        "created_at": now - 60.0,
                    },
                    f,
                )

            item = rp.SessionAuditItem(
                cid="synth-paused-0003",
                title="Synthetic Interrupted Task",
                project_id="proj-example",
                project_name="example-app",
                workspace_path=os.path.join(tmp, "missing-ws"),
                run_state="RUN_STATE_IDLE",
                category="PAUSED_INTERRUPTED",
                reason="interrupted",
                update_epoch=now - 30.0,
                step_count=4,
                model="synth-model",
            )

            def make_fake_rpc(log: list[tuple[str, dict]]):
                def _fake(method: str, payload: dict, **_kwargs):
                    log.append((method, payload))
                    if method == "ListConversations":
                        return {
                            "conversations": [{"id": "synth-listed-1"}, {"id": "synth-listed-2"}],
                            "nextPageToken": "",
                        }
                    if method == "GetConversation":
                        cid = payload.get("conversationId", "")
                        return {
                            "conversation": {
                                "id": cid,
                                "annotations": {"archived": False},
                                "state": {"runState": "RUN_STATE_IDLE"},
                            }
                        }
                    if method == "CreateConversation":
                        return {"conversation": {"id": "synth-spawned-0004"}}
                    if method == "UpdateConversation":
                        return {
                            "conversation": {
                                "id": payload.get("conversationId", ""),
                                "annotations": {"archived": True},
                            }
                        }
                    return {}

                return _fake

            # 1. mock.patch.object(rp, "call_conversation_rpc", ...)
            calls_obj: list[tuple[str, dict]] = []
            with mock.patch.object(rp, "call_conversation_rpc", side_effect=make_fake_rpc(calls_obj)):
                listed = rp.list_recent_conversations(5)
                arch = rp.archive_conversation("synth-arch-1")
                worker = rp.archive_after_stop_worker(
                    parent_cid,
                    child_cid,
                    brain_root=brain_dir,
                    anchor_root=anc_dir,
                    now_epoch=now,
                )
                resumed = rp.resume_single_session(
                    item,
                    prompt="continue",
                    dry_run=False,
                    archive_source=True,
                    cg_scripts_dir=os.path.join(tmp, "no-cg"),
                )

            self.assertEqual([c["id"] for c in listed], ["synth-listed-1", "synth-listed-2"])
            self.assertTrue(arch["ok"])
            self.assertTrue(worker["ok"])
            self.assertTrue(resumed["ok"])
            self.assertTrue(resumed["source_archived"])
            self.assertEqual(
                [m for m, _ in calls_obj],
                [
                    "ListConversations",
                    "UpdateConversation",
                    "GetConversation",
                    "GetConversation",
                    "UpdateConversation",
                    "CreateConversation",
                    "UpdateConversation",
                ],
            )

            # 2. mock.patch("resume_paused.call_conversation_rpc", ...)
            calls_str: list[tuple[str, dict]] = []
            with mock.patch("resume_paused.call_conversation_rpc", side_effect=make_fake_rpc(calls_str)):
                self.assertEqual(len(rp.list_recent_conversations(2)), 2)
                self.assertTrue(rp.archive_conversation("synth-arch-2")["ok"])
                self.assertEqual(
                    rp.find_superseded_conversations(
                        limit=2,
                        caller_cid="synth-caller",
                        brain_root=brain_dir,
                        anchor_root=anc_dir,
                        now_epoch=now,
                    ),
                    [],
                )
                self.assertEqual(
                    rp.archive_superseded_sessions(
                        limit=2,
                        caller_cid="synth-caller",
                        brain_root=brain_dir,
                        anchor_root=anc_dir,
                        now_epoch=now,
                    ),
                    [],
                )
                self.assertTrue(
                    rp.archive_after_stop_worker(
                        parent_cid,
                        child_cid,
                        brain_root=brain_dir,
                        anchor_root=anc_dir,
                        now_epoch=now,
                    )["ok"]
                )
                self.assertTrue(
                    rp.resume_single_session(
                        item,
                        prompt="continue",
                        dry_run=False,
                        archive_source=True,
                        cg_scripts_dir=os.path.join(tmp, "no-cg"),
                    )["ok"]
                )
            self.assertEqual(len(calls_str), 9)

            # 3. 顯式 rpc_fn 依賴注入（即使全域 call_conversation_rpc 被封鎖亦不觸發）
            calls_di: list[tuple[str, dict]] = []
            injected = make_fake_rpc(calls_di)
            with mock.patch.object(
                rp,
                "call_conversation_rpc",
                side_effect=AssertionError("global call_conversation_rpc must not be called when rpc_fn is injected"),
            ):
                self.assertEqual(len(rp.list_recent_conversations(2, rpc_fn=injected)), 2)
                self.assertTrue(rp.archive_conversation("synth-arch-3", rpc_fn=injected)["ok"])
                self.assertTrue(
                    rp.archive_after_stop_worker(
                        parent_cid,
                        child_cid,
                        brain_root=brain_dir,
                        anchor_root=anc_dir,
                        now_epoch=now,
                        rpc_fn=injected,
                    )["ok"]
                )
                self.assertTrue(
                    rp.resume_single_session(
                        item,
                        prompt="continue",
                        dry_run=False,
                        archive_source=True,
                        cg_scripts_dir=os.path.join(tmp, "no-cg"),
                        rpc_fn=injected,
                    )["ok"]
                )
            self.assertEqual(len(calls_di), 7)

            # 4. 針對 transcript 子系統匯出函式的 patch.object(rp, ...) 同樣可被 audit_sessions / classify_leaf_session 攔截
            fake_conv = {
                "id": "synth-leaf-0099",
                "metadata": {"projectId": "proj-patched", "createTime": "2026-06-01T00:00:00Z"},
                "annotations": {"title": "Patched Transcript Check"},
                "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-06-01T00:05:00Z"},
            }
            fake_store = rp.AnchorLineageStore(
                available=True,
                incoming_by_spawned={"synth-leaf-0099": {"source_cid": "synth-old", "created_at": now - 10.0}},
            )
            with mock.patch.object(
                rp, "load_projects_map", return_value={"proj-patched": ("example-patched", "/tmp/example-ws")}
            ), mock.patch.object(
                rp, "load_anchor_store", return_value=fake_store
            ), mock.patch.object(
                rp, "inspect_transcript", return_value=rp.TranscriptSummary(exists=True, step_count=1, planner_count=0)
            ), mock.patch.object(
                rp, "read_anchor_section5", return_value="## 5. Next steps\nAwaiting owner approval before release."
            ):
                audited_items, _ = rp.audit_sessions(
                    conversations=[fake_conv],
                    caller_cid="synth-caller",
                    brain_root=brain_dir,
                    config_root=os.path.join(tmp, "cfg"),
                    anchor_root=anc_dir,
                    now_epoch=1780272400.0,
                )
            self.assertEqual(len(audited_items), 1)
            self.assertEqual(audited_items[0].project_name, "example-patched")
            self.assertEqual(audited_items[0].category, "BLOCKED_GATE")

    def test_direct_subsystem_apis_with_synthetic_fixtures(self) -> None:
        # 1. radar_text_hygiene 直接呼叫
        self.assertEqual(radar_text_hygiene._strip_invisible_unicode("ab\u200bcd"), "abcd")
        self.assertEqual(
            radar_text_hygiene._strip_fenced_and_inline_code("Hello `Option A` and\n```\nOption B\n```\ndone").strip(),
            "Hello   and\n\n\n\ndone",
        )
        self.assertTrue(radar_text_hygiene._has_positive_continue_fix_intent("請幫我繼續修這個問題"))
        self.assertFalse(radar_text_hygiene._has_positive_continue_fix_intent("不要「繼續修」，先停下"))
        self.assertTrue(radar_text_hygiene.matches_gate_pattern("Awaiting owner\u200b approval"))

        # 2. radar_rpc 直接呼叫
        self.assertEqual(radar_rpc.validate_loopback_url("localhost:41234"), "http://127.0.0.1:41234")
        self.assertEqual(radar_rpc.validate_loopback_url("https://[::1]:9000/"), "https://[::1]:9000")
        with self.assertRaises(radar_rpc.LoopbackRpcError):
            radar_rpc.validate_loopback_url("https://example.com:443")
        self.assertEqual(radar_rpc._as_dict({"k": 1}), {"k": 1})
        self.assertEqual(radar_rpc._as_dict(["bad"]), {})
        self.assertIsNone(radar_rpc._optional_dict(["bad"]))
        self.assertEqual(radar_rpc._validated_run_state({}), "RUN_STATE_IDLE")
        self.assertIsNone(radar_rpc._validated_run_state({"runState": 123}))
        self.assertEqual(radar_rpc._as_str_list(["a", 2, "b"]), ["a", "b"])
        self.assertEqual(radar_rpc._parse_nonneg_int("42"), 42)
        self.assertEqual(radar_rpc._parse_nonneg_int(True), 0)
        self.assertGreater(radar_rpc.parse_iso_epoch("2026-06-01T00:00:00z"), 0.0)

        # 3. radar_transcript 直接呼叫（100% 合成目錄）
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = os.path.join(tmp, "config")
            os.makedirs(os.path.join(cfg_dir, "projects"), exist_ok=True)
            ws_dir = os.path.join(tmp, "example-workspace")
            with open(os.path.join(cfg_dir, "projects", "p1.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "id": "proj-synth-1",
                        "name": "example-proj",
                        "projectResources": {"resources": [{"folderUri": f"file://{ws_dir}"}]},
                    },
                    f,
                )
            self.assertEqual(
                radar_transcript.load_projects_map(cfg_dir),
                {"proj-synth-1": ("example-proj", ws_dir)},
            )

            brain_dir = os.path.join(tmp, "brain")
            log_dir = os.path.join(brain_dir, "cid-synth-1", ".system_generated", "logs")
            os.makedirs(log_dir, exist_ok=True)
            with open(os.path.join(log_dir, "transcript.jsonl"), "w", encoding="utf-8") as f:
                f.write(
                    json.dumps(
                        {
                            "type": "USER_INPUT",
                            "source": "USER_EXPLICIT",
                            "created_at": "2026-06-01T01:00:00Z",
                            "content": "<USER_REQUEST>\n  Fix   example   bug \n</USER_REQUEST>",
                        }
                    )
                    + "\n"
                )
                f.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "model": "synth-pro",
                            "content": "Completed synthetic check.",
                        }
                    )
                    + "\n"
                )
            ts = radar_transcript.inspect_transcript(brain_dir, "cid-synth-1")
            self.assertTrue(ts.exists)
            self.assertEqual(ts.planner_count, 1)
            self.assertEqual(ts.last_user_text, "Fix example bug")
            self.assertEqual(ts.last_model, "synth-pro")

            snap_ok = os.path.join(tmp, "snap-ok.md")
            with open(snap_ok, "w", encoding="utf-8") as f:
                f.write("## 1. Goal\nx\n\n## 5. Next steps\n- Run offline tests\n")
            self.assertIn("Run offline tests", radar_transcript.read_anchor_section5({"snapshot_path": snap_ok}))

            snap_big = os.path.join(tmp, "snap-big.md")
            with open(snap_big, "w", encoding="utf-8") as f:
                f.write("x" * (radar_rpc.MAX_RPC_BYTES + 10))
            self.assertEqual(
                radar_transcript.read_anchor_section5({"snapshot_path": snap_big}),
                radar_transcript._ANCHOR_TRUNCATED_SENTINEL,
            )

    def test_standalone_install_copies_all_radar_submodules_safely(self) -> None:
        """驗證 install.sh --standalone 在含空白路徑下仍完整複製所有 radar_*.py 且獨立目錄可正常載入執行。"""
        with tempfile.TemporaryDirectory() as tmp:
            spaced_repo = os.path.join(tmp, "repo with space")
            spaced_home = os.path.join(tmp, "home with space")
            os.makedirs(os.path.join(spaced_repo, "scripts"), exist_ok=True)
            os.makedirs(os.path.join(spaced_repo, "skills", "resume-paused"), exist_ok=True)

            shutil.copy2(
                os.path.join(_REPO_ROOT, "skills", "resume-paused", "SKILL.md"),
                os.path.join(spaced_repo, "skills", "resume-paused", "SKILL.md"),
            )
            for name in os.listdir(_SCRIPTS_DIR):
                src = os.path.join(_SCRIPTS_DIR, name)
                if os.path.isfile(src) and (name.endswith(".py") or name == "install.sh"):
                    shutil.copy2(src, os.path.join(spaced_repo, "scripts", name))

            env = dict(os.environ, HOME=spaced_home)
            proc = subprocess.run(
                ["sh", os.path.join(spaced_repo, "scripts", "install.sh"), "--standalone"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

            dest_scripts = os.path.join(spaced_home, ".gemini", "config", "skills", "resume-paused", "scripts")
            expected_files = {
                "resume_paused.py",
                "auto_archive_hook.py",
                "hook_adapter.py",
                "radar_guardrails.py",
                "radar_enrich.py",
                "radar_text_hygiene.py",
                "radar_rpc.py",
                "radar_transcript.py",
            }
            installed = set(os.listdir(dest_scripts))
            self.assertTrue(expected_files.issubset(installed), f"Missing standalone files: {expected_files - installed}")
            for fname in expected_files:
                mode = os.stat(os.path.join(dest_scripts, fname)).st_mode
                self.assertTrue(bool(mode & stat.S_IXUSR), f"{fname} should be executable")

            # 在完全隔離的工作目錄執行已安裝的 standalone resume_paused.py 與 auto_archive_hook.py，確認無漏裝 radar_* 或 hook_adapter
            isolated_env = dict(
                env,
                COMPACTION_GUARD_ANCHOR_ROOT=os.path.join(spaced_home, "no-anchors"),
                ANTIGRAVITY_CONVERSATION_ID="",
            )
            help_proc = subprocess.run(
                [sys.executable, os.path.join(dest_scripts, "resume_paused.py"), "--help"],
                cwd=spaced_home,
                env=isolated_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(help_proc.returncode, 0, msg=help_proc.stderr)
            self.assertIn("--scan", help_proc.stdout)

            hook_proc = subprocess.run(
                [sys.executable, os.path.join(dest_scripts, "auto_archive_hook.py")],
                cwd=spaced_home,
                env=isolated_env,
                input='{"hookEventName":"Stop"}',
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(hook_proc.returncode, 0, msg=hook_proc.stderr)
            self.assertEqual(json.loads(hook_proc.stdout), {"decision": "stop"})

    def test_monkeypatch_inspect_transcript_intercepts_supersession_epoch(self) -> None:
        """回歸 CodeRabbit：透過 resume_paused.inspect_transcript 打補丁須攔截 effective_supersession_epoch 內子對話讀取。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            brain = os.path.join(tmpdir, "brain")
            anc = os.path.join(tmpdir, "anchors")
            os.makedirs(brain, exist_ok=True)
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            with open(os.path.join(anc, ".relays", "relay-1.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source_cid": "parent-cid",
                        "spawned_cid": "child-cid",
                        "created_at": 100.0,
                        "operation_id": "op-1",
                    },
                    f,
                )
            child_summary = rp.TranscriptSummary(exists=True, step_count=2, planner_count=1, last_user_epoch=200.0)
            parent_summary = rp.TranscriptSummary(exists=True, step_count=2, planner_count=1, last_user_epoch=150.0)

            def _fake_inspect(_brain: str, cid: str) -> rp.TranscriptSummary:
                return child_summary if cid == "child-cid" else parent_summary

            convs = [
                {
                    "id": "parent-cid",
                    "state": {"runState": "RUN_STATE_IDLE"},
                    "annotations": {"title": "Parent"},
                },
                {
                    "id": "child-cid",
                    "state": {"runState": "RUN_STATE_IDLE"},
                    "annotations": {"title": "Child"},
                },
            ]
            with mock.patch.object(rp, "inspect_transcript", side_effect=_fake_inspect) as m_inspect:
                candidates = rp.find_superseded_conversations(
                    conversations=convs,
                    brain_root=brain,
                    anchor_root=anc,
                    now_epoch=250.0,
                )
            called_cids = [call.args[1] for call in m_inspect.call_args_list]
            self.assertIn("child-cid", called_cids)
            self.assertEqual([c["cid"] for c in candidates], ["parent-cid"])


if __name__ == "__main__":
    unittest.main()
