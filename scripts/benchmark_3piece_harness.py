#!/usr/bin/env python3
"""
檔案用途：對應三件套（agent-verification-skills、antigravity-session-radar／agy-session-radar、reviewlatch）的純離線合成基準測試腳本；另選配驗證第三方 Compaction Guard 交棒格式相容性（零外部依賴、零真實憑證）。
所在層：基準驗證腳本；主要關聯：scripts/resume_paused.py、scripts/auto_archive_hook.py、docs/3-piece-harness-benchmark.md。
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import resume_paused as rp  # noqa: E402

FIVE_SECTIONS_RE = re.compile(r"(?m)^##[ \t]+([1-5])\.[ \t]+([^\r\n]+)\r?$")
AGY_RECEIPT_RE = re.compile(r"<!--\s*agy-review-state:v1\s+(\{[^\n]+\})\s*-->")


@dataclass(frozen=True)
class HarnessWorkloadConfig:
    chains: int = 12
    generations_per_chain: int = 4
    iterations: int = 3
    compaction_guard_dir: Optional[str] = None
    reviewlatch_dir: Optional[str] = None


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _session_key(cid: str) -> str:
    return "cid-" + _sha256(cid)[:24]


def _percentile(values: List[float], ratio: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(ratio * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _write_transcript(brain_root: str, cid: str, events: List[Dict[str, Any]]) -> str:
    log_dir = os.path.join(brain_root, cid, ".system_generated", "logs")
    os.makedirs(log_dir, exist_ok=True)
    path = os.path.join(log_dir, "transcript.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    return path


def _write_private_json(path: str, data: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.chmod(path, 0o600)


def _validate_five_sections(markdown: str) -> bool:
    matches = list(FIVE_SECTIONS_RE.finditer(markdown))
    if [m.group(1) for m in matches] != list("12345"):
        return False
    for idx, match in enumerate(matches):
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(markdown)
        if not markdown[match.end():end].strip():
            return False
    return True


def _build_synthetic_workload(
    tmp: str,
    cfg: HarnessWorkloadConfig,
) -> Tuple[str, str, str, List[Dict[str, Any]], Dict[str, str], List[str], List[str]]:
    brain = os.path.join(tmp, "brain")
    antigravity_cfg = os.path.join(tmp, "config")
    anchors = os.path.join(tmp, "anchors")
    os.makedirs(os.path.join(antigravity_cfg, "projects"), exist_ok=True)
    os.makedirs(os.path.join(anchors, ".relays"), exist_ok=True)
    os.makedirs(os.path.join(anchors, ".bindings"), exist_ok=True)
    os.makedirs(os.path.join(anchors, ".operations"), exist_ok=True)

    projects = ["core-api", "web-app", "worker-ops"]
    ws_paths: List[str] = []
    for idx, pname in enumerate(projects, 1):
        ws = os.path.join(tmp, "workspaces", pname)
        os.makedirs(ws, exist_ok=True)
        ws_paths.append(ws)
        _write_private_json(
            os.path.join(antigravity_cfg, "projects", f"p{idx}.json"),
            {
                "id": f"proj-{idx}",
                "name": pname,
                "projectResources": {"resources": [{"folderUri": f"file://{ws}"}]},
            },
        )

    iso_old = "2026-12-28T04:00:00Z"
    iso_mid = "2026-12-28T07:00:00Z"
    iso_recent = "2026-12-28T10:00:00Z"
    conversations: List[Dict[str, Any]] = []
    expected_superseded: List[str] = []
    expected_reactivated: List[str] = []
    expected_states: Dict[str, str] = {}

    # 1. 多代交棒鏈（選配第三方 Compaction Guard relays + native resumed-from tags）
    for c_idx in range(cfg.chains):
        proj_id = f"proj-{(c_idx % len(projects)) + 1}"
        ws = ws_paths[c_idx % len(projects)]
        prev_cid: Optional[str] = None
        for gen in range(cfg.generations_per_chain):
            cid = f"chain-{c_idx:03d}-gen-{gen:02d}-aaaa1111"
            is_last = gen == cfg.generations_per_chain - 1
            # 鏈 0 第 0 代模擬使用者明確回到舊對話追問，驗證 reactivation 不可被錯誤歸檔
            reactivated = c_idx == 0 and gen == 0
            events: List[Dict[str, Any]] = [
                {
                    "type": "USER_INPUT",
                    "source": "USER_EXPLICIT",
                    "created_at": iso_recent if reactivated else iso_old,
                    "content": "Follow-up in parent" if reactivated else f"Chain {c_idx} gen {gen}",
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "input_tokens": 272000 if not is_last else 110000,
                    "cache_read_tokens": 12000,
                    "content": (
                        f"### Done\n- Delivered synthetic chain {c_idx} gen {gen}.\n"
                        if is_last or reactivated
                        else "Context watermark reached; relaying cleanly."
                    ),
                },
            ]
            _write_transcript(brain, cid, events)
            tags = [f"resumed-from:{prev_cid}"] if prev_cid else []
            conversations.append(
                {
                    "id": cid,
                    "metadata": {"projectId": proj_id, "createTime": iso_old, "tags": tags},
                    "annotations": {"title": f"Chain {c_idx} gen {gen}"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent if is_last else iso_old},
                }
            )
            if prev_cid is not None:
                op_id = _sha256(f"op-{c_idx}-{gen}")
                _write_private_json(
                    os.path.join(anchors, ".relays", f"relay-{_session_key(prev_cid)}.json"),
                    {
                        "source_cid": prev_cid,
                        "spawned_cid": cid,
                        "operation_id": op_id,
                        "created_at": 1798440000 + gen,
                        "workspace_path": ws,
                    },
                )
                _write_private_json(
                    os.path.join(anchors, ".bindings", f"binding-{_session_key(cid)}.json"),
                    {
                        "parent_cid": prev_cid,
                        "operation_id": op_id,
                        "delivery_state": "acknowledged",
                        "consumed_at": 1798440010 + gen,
                    },
                )
                if not (c_idx == 0 and gen - 1 == 0):
                    expected_superseded.append(prev_cid)
                else:
                    expected_reactivated.append(prev_cid)
            if is_last:
                expected_states[cid] = "DONE"
            prev_cid = cid

    # 2. 六態葉節點（涵蓋安全自動續跑與受保護閘門）
    leaf_specs = [
        (
            "leaf-unstarted-1111aaaa",
            "proj-1",
            "RUN_STATE_IDLE",
            None,
            "PAUSED_UNSTARTED",
        ),
        (
            "leaf-interrupted-2222bbbb",
            "proj-2",
            "RUN_STATE_IDLE",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_mid, "content": "Fix parser"},
                {"type": "PLANNER_RESPONSE", "status": "DONE", "content": ""},
            ],
            "PAUSED_INTERRUPTED",
        ),
        (
            "leaf-waiting-3333cccc",
            "proj-1",
            "RUN_STATE_IDLE",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_mid, "content": "Choose cache"},
                {
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "Option A: SQLite WAL\nOption B: DuckDB\nWhich option would you like me to implement?",
                },
            ],
            "WAITING_USER",
        ),
        (
            "leaf-blocked-4444dddd",
            "proj-3",
            "RUN_STATE_IDLE",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_mid, "content": "Review loop"},
                {
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "Review round 3 hit stop_loss (`BLOCKED_GATE`). Awaiting human review before merge.",
                },
            ],
            "BLOCKED_GATE",
        ),
        (
            "leaf-running-5555eeee",
            "proj-2",
            "RUN_STATE_RUNNING",
            [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "Running task"}],
            "RUNNING",
        ),
    ]
    for cid, proj_id, run_state, evs, state_label in leaf_specs:
        if evs is not None:
            _write_transcript(brain, cid, evs)
        conversations.append(
            {
                "id": cid,
                "metadata": {"projectId": proj_id, "createTime": iso_mid},
                "annotations": {"title": f"Leaf {state_label}"},
                "state": {"runState": run_state, "updateTime": iso_recent},
            }
        )
        expected_states[cid] = state_label

    # PAUSED_PENDING_RELAY 透過未完成的 .operations 記錄建立
    pending_cid = "leaf-pending-6666ffff"
    _write_transcript(brain, pending_cid, [])
    conversations.append(
        {
            "id": pending_cid,
            "metadata": {"projectId": "proj-3", "createTime": iso_recent},
            "annotations": {"title": "Leaf PAUSED_PENDING_RELAY"},
            "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent},
        }
    )
    _write_private_json(
        os.path.join(anchors, ".operations", f"{_session_key(pending_cid)}.json"),
        {"source_cid": pending_cid, "phase": "prepared", "operation_id": _sha256("pending-1")},
    )
    expected_states[pending_cid] = "PAUSED_PENDING_RELAY"

    return brain, antigravity_cfg, anchors, conversations, expected_states, expected_superseded, expected_reactivated


def _evaluate_reviewlatch_synthetic_scenarios() -> Dict[str, Any]:
    """離線驗證簡化版 ReviewLatch 狀態轉移情境（Round 1/2/3 + Stale Head，非真實 AgyReviewReceiptV1 解析器）。"""
    head_a = "a" * 40
    head_b = "b" * 40
    scenarios = [
        {"name": "round1_clean", "round": 1, "blocking": 0, "receipt_head": head_a, "current_head": head_a, "expected_action": "clean", "expected_relay": "idle"},
        {"name": "round2_blocking_fix", "round": 2, "blocking": 2, "receipt_head": head_a, "current_head": head_a, "expected_action": "fix_and_recheck", "expected_relay": "continue"},
        {"name": "round3_stop_loss", "round": 3, "blocking": 1, "receipt_head": head_a, "current_head": head_a, "expected_action": "stop_loss", "expected_relay": "idle"},
        {"name": "stale_post_review_push", "round": 1, "blocking": 0, "receipt_head": head_a, "current_head": head_b, "expected_action": "stale_blocked", "expected_relay": "continue"},
    ]
    passed = 0
    details = []
    for sc in scenarios:
        receipt = {
            "schemaVersion": 1,
            "prNumber": 42,
            "round": sc["round"],
            "maxRounds": 3,
            "headSha": sc["receipt_head"],
            "action": "clean" if sc["blocking"] == 0 else ("stop_loss" if sc["round"] >= 3 else "fix_and_recheck"),
        }
        comment = f"<!-- agy-review-state:v1 {json.dumps(receipt, separators=(',', ':'))} -->\nSummary"
        match = AGY_RECEIPT_RE.search(comment)
        assert match is not None
        parsed = json.loads(match.group(1))
        stale = parsed["headSha"] != sc["current_head"]
        action = "stale_blocked" if stale else parsed["action"]
        relay_mode = "idle" if (action in ("clean", "stop_loss")) else "continue"
        ok = action == sc["expected_action"] and relay_mode == sc["expected_relay"]
        if ok:
            passed += 1
        details.append({"scenario": sc["name"], "action": action, "relayMode": relay_mode, "ok": ok})
    return {"total": len(scenarios), "passed": passed, "details": details}


_SIBLING_CHECK_ERRORS = (
    OSError,
    subprocess.CalledProcessError,
    subprocess.TimeoutExpired,
    json.JSONDecodeError,
    ValueError,
)


def _format_sibling_error(exc: BaseException) -> str:
    if isinstance(exc, subprocess.CalledProcessError):
        detail = " ".join((exc.stderr or "").strip().split())
        if detail:
            return f"{type(exc).__name__}: {exc} ({detail[:200]})"
    return f"{type(exc).__name__}: {exc}"


def _run_hook_fast_path(hook_script: str, anc_root: str, cid: str, event_name: str) -> Tuple[float, Dict[str, Any]]:
    env = dict(os.environ, COMPACTION_GUARD_ANCHOR_ROOT=anc_root)
    payload = json.dumps({"hookEventName": event_name, "conversationId": cid})
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-B", hook_script],
        input=payload,
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
        check=True,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    # 不可將空白 stdout 補成 {}，否則 SessionStart Hook 漏輸出也會被誤判通過。
    raw_stdout = proc.stdout.strip()
    if not raw_stdout:
        raise ValueError(f"{event_name} hook emitted empty stdout")
    parsed = json.loads(raw_stdout)
    if not isinstance(parsed, dict):
        raise ValueError(f"{event_name} hook emitted non-object JSON: {type(parsed).__name__}")
    return elapsed_ms, parsed


def _run_live_sibling_checks(
    tmp: str,
    compaction_guard_dir: Optional[str],
    reviewlatch_dir: Optional[str],
) -> Dict[str, Any]:
    sibling_results: Dict[str, Any] = {"enabled": False}
    if not compaction_guard_dir and not reviewlatch_dir:
        return sibling_results

    sibling_results["enabled"] = True
    if compaction_guard_dir:
        # 先展開並轉成絕對路徑，與 reviewlatch_dir 處理一致並支援波浪號路徑。
        cg_dir = os.path.abspath(os.path.expanduser(compaction_guard_dir))
        anchor_py = os.path.join(cg_dir, "scripts", "anchor.py")
        ws = os.path.join(tmp, "sibling-ws")
        store = os.path.join(tmp, "sibling-anchors")
        os.makedirs(ws, exist_ok=True)
        os.makedirs(store, mode=0o700, exist_ok=True)
        note_path = os.path.join(tmp, "sibling-anchor.md")
        note = "\n\n".join(f"## {i}. Section {i}\nSynthetic sibling step {i}." for i in range(1, 6))
        with open(note_path, "w", encoding="utf-8") as f:
            f.write(note)
        env = dict(os.environ, COMPACTION_GUARD_ANCHOR_ROOT=store)
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                [sys.executable, "-B", anchor_py, "write", "--workspace", ws, "--file", note_path],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=True,
            )
            cg_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            saved = json.loads(proc.stdout)
            if not isinstance(saved, dict):
                raise ValueError(f"Expected JSON object, got {type(saved).__name__}")
            sibling_results["compaction_guard"] = {
                "ok": saved.get("ok") is True,
                "revision": saved.get("revision"),
                "latency_ms": cg_ms,
            }
        except _SIBLING_CHECK_ERRORS as exc:
            # 捕捉單一跨倉檢查例外並寫入報告，讓 --json 呼叫端仍能取得結構化失敗內容與非零結束碼。
            sibling_results["compaction_guard"] = {
                "ok": False,
                "error": _format_sibling_error(exc),
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

    if reviewlatch_dir:
        # 先轉為絕對路徑再組裝參數，避免 subprocess 切換 cwd 後相對路徑被重複前綴。
        rl_dir = os.path.abspath(os.path.expanduser(reviewlatch_dir))
        cli_ts = os.path.join(rl_dir, "src", "cli.ts")
        cfg_file = os.path.join(rl_dir, "examples", "reviewlatch.json")
        snap_file = os.path.join(rl_dir, "examples", "ready.json")
        t0 = time.perf_counter()
        try:
            hp = subprocess.run(
                ["bun", "--no-env-file", cli_ts, "handoff-plan", "--snapshot", snap_file, "--config", cfg_file, "--auto-continue", "--json"],
                cwd=rl_dir,
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            rl_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            hp_doc = json.loads(hp.stdout)
            if not isinstance(hp_doc, dict):
                raise ValueError(f"Expected JSON object, got {type(hp_doc).__name__}")
            # 錯誤 payload 也會帶 schemaVersion: 1，因此需同時排除 error 並確認 relayMode。
            sibling_results["reviewlatch"] = {
                "ok": (
                    hp_doc.get("schemaVersion") == 1
                    and "error" not in hp_doc
                    and hp_doc.get("relayMode") in ("idle", "continue")
                ),
                "relayMode": hp_doc.get("relayMode"),
                "idleReason": hp_doc.get("idleReason"),
                "latency_ms": rl_ms,
            }
        except _SIBLING_CHECK_ERRORS as exc:
            # 與 Compaction Guard 分開捕捉，確保其中一個失敗時另一個仍會完成驗證與輸出。
            sibling_results["reviewlatch"] = {
                "ok": False,
                "error": _format_sibling_error(exc),
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

    return sibling_results


def run_benchmark(cfg: HarnessWorkloadConfig) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="agy-3piece-bench-") as tmp:
        brain, antigravity_cfg, anchors, conversations, expected_states, expected_superseded, expected_reactivated = (
            _build_synthetic_workload(tmp, cfg)
        )

        # Optional handoff adapter: 驗證五段式 Anchor 格式契約（非三件套 Layer 1 agent-verification-skills）
        sample_anchor = "\n\n".join(f"## {i}. Section {i}\nSynthetic content {i}" for i in range(1, 6))
        anchor_valid = _validate_five_sections(sample_anchor)

        # Layer 2: 執行真實 Session Radar 分類、Lineage 消歧與 Hook Fast-Path
        scan_latencies_ms: List[float] = []
        audit_items: List[Any] = []
        now_epoch = 1798460000.0
        # 暫時移除環境中的自訂閘門正則，避免本機規則汙染合成基準的期望分類結果。
        prev_extra_gate = os.environ.pop("AGY_SESSION_RADAR_EXTRA_GATE_REGEX", None)
        try:
            for _ in range(max(1, cfg.iterations)):
                t0 = time.perf_counter()
                audit_items, _ = rp.audit_sessions(
                    conversations=conversations,
                    limit=max(80, len(conversations) + 10),
                    brain_root=brain,
                    config_root=antigravity_cfg,
                    anchor_root=anchors,
                    now_epoch=now_epoch,
                    max_age_hours=72.0,
                )
                scan_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        finally:
            if prev_extra_gate is not None:
                os.environ["AGY_SESSION_RADAR_EXTRA_GATE_REGEX"] = prev_extra_gate

        classified = {item.cid: item.category for item in audit_items}
        state_mismatches = {
            cid: {"expected": exp, "actual": classified.get(cid)}
            for cid, exp in expected_states.items()
            if classified.get(cid) != exp
        }
        superseded_leaks = [cid for cid in expected_superseded if cid in classified]
        reactivated_dropped = [cid for cid in expected_reactivated if cid not in classified]
        auto_resume_candidates = [item.cid for item in rp.select_targets(audit_items, [], False)]
        protected_leaked = [
            cid
            for cid in auto_resume_candidates
            if expected_states.get(cid) in ("BLOCKED_GATE", "WAITING_USER")
        ]

        hook_script = os.path.join(SCRIPT_DIR, "auto_archive_hook.py")
        stop_ms, stop_out = _run_hook_fast_path(hook_script, anchors, "non-relayed-leaf-cid", "Stop")
        start_ms, start_out = _run_hook_fast_path(hook_script, anchors, "non-relayed-leaf-cid", "SessionStart")

        # Layer 3: ReviewLatch 合成治理不變量 + 選配跨倉真實 CLI 實測
        rl_summary = _evaluate_reviewlatch_synthetic_scenarios()
        sibling = _run_live_sibling_checks(tmp, cfg.compaction_guard_dir, cfg.reviewlatch_dir)

        total_expected = len(expected_states)
        matched_states = total_expected - len(state_mismatches)
        # 改用真實命中比例計算準確率（無期望樣本時為 0.0），避免部分錯判直接崩為 0.0 而失真。
        classification_accuracy = (matched_states / total_expected) if total_expected > 0 else 0.0
        total_conversations = len(conversations)
        p50_ms = _percentile(scan_latencies_ms, 0.50)
        p95_ms = _percentile(scan_latencies_ms, 0.95)
        # 任一已啟用的跨倉 CLI 檢查若驗證失敗（或缺少結果項），整體結果必須 fail closed。
        sibling_entries = [value for value in sibling.values() if isinstance(value, dict)]
        siblings_ok = (not sibling.get("enabled")) or (
            bool(sibling_entries) and all(entry.get("ok") is True for entry in sibling_entries)
        )
        all_ok = (
            anchor_valid
            and not state_mismatches
            and not superseded_leaks
            and not reactivated_dropped
            and not protected_leaked
            and stop_out == {"decision": "stop"}
            and start_out == {}
            and rl_summary["passed"] == rl_summary["total"]
            and siblings_ok
        )

        return {
            "ok": all_ok,
            "synthetic": True,
            "workload": {
                "total_conversations": total_conversations,
                "handoff_chains": cfg.chains,
                "generations_per_chain": cfg.generations_per_chain,
                "active_leaves": len(classified),
                "iterations": cfg.iterations,
            },
            "layer1_agent_verification_skills": {
                "executed_here": False,
                "note": "Verified in sunpochin/agent-verification-skills via scripts/check.py",
            },
            "optional_compaction_guard_adapter": {
                "five_section_contract_valid": anchor_valid,
                "relays_written": cfg.chains * (cfg.generations_per_chain - 1),
            },
            "layer2_session_radar": {
                "scan_latency_p50_ms": p50_ms,
                "scan_latency_p95_ms": p95_ms,
                "state_classification_accuracy": classification_accuracy,
                "state_mismatches": state_mismatches,
                "superseded_ancestors_collapsed": len(expected_superseded) - len(superseded_leaks),
                "superseded_leaks": superseded_leaks,
                "reactivated_parents_preserved": len(expected_reactivated) - len(reactivated_dropped),
                "protected_gates_excluded": len(protected_leaked) == 0,
                "stop_hook_fast_path_ms": round(stop_ms, 2),
                "stop_hook_protojson": stop_out,
                "session_start_hook_fast_path_ms": round(start_ms, 2),
                "session_start_hook_protojson": start_out,
            },
            "layer3_reviewlatch": rl_summary,
            "sibling_integration": sibling,
        }


def format_markdown(report: Dict[str, Any]) -> str:
    w = report["workload"]
    l2 = report["layer2_session_radar"]
    l3 = report["layer3_reviewlatch"]
    lines = [
        "# Synthetic 3-Piece Harness Benchmark",
        "",
        f"- **Status**: {'PASS' if report['ok'] else 'FAIL'} (synthetic workload, zero live host or GitHub calls)",
        f"- **Workload**: {w['total_conversations']} conversations ({w['handoff_chains']} chains x {w['generations_per_chain']} gens, {w['active_leaves']} active leaves, {w['iterations']} scan iterations)",
        f"- **Layer 1 Agent Verification Skills**: not executed here (verified in `sunpochin/agent-verification-skills` via `scripts/check.py`)",
        f"- **Layer 2 Discovery Latency**: p50 = `{l2['scan_latency_p50_ms']} ms`, p95 = `{l2['scan_latency_p95_ms']} ms`",
        f"- **Lineage & Gate Safety**: collapsed `{l2['superseded_ancestors_collapsed']}` superseded parents, preserved `{l2['reactivated_parents_preserved']}` reactivated parent(s), protected gates excluded = `{l2['protected_gates_excluded']}`",
        f"- **Hook Fast-Path**: Stop `{l2['stop_hook_fast_path_ms']} ms` (`{json.dumps(l2['stop_hook_protojson'])}`), SessionStart `{l2['session_start_hook_fast_path_ms']} ms` (`{json.dumps(l2['session_start_hook_protojson'])}`)",
        f"- **Layer 3 ReviewLatch Contract**: {l3['passed']}/{l3['total']} simplified governance scenarios passed (clean, round-2 continue, round-3 stop_loss, stale-head block)",
    ]
    sib = report.get("sibling_integration") or {}
    if sib.get("enabled"):
        lines.append(f"- **Optional Live Sibling Cross-Check**: `{json.dumps(sib, ensure_ascii=False)}`")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Synthetic 3-piece harness benchmark (agent-verification-skills + antigravity-session-radar/agy-session-radar + reviewlatch; optional Compaction Guard handoff adapter)."
    )
    parser.add_argument("--chains", type=int, default=12)
    parser.add_argument("--generations", type=int, default=4)
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument(
        "--compaction-guard-dir",
        default=None,
        help="Optional third-party Compaction Guard checkout for handoff-artifact CLI cross-check.",
    )
    parser.add_argument(
        "--reviewlatch-dir",
        default=None,
        help="Optional ReviewLatch checkout for handoff-plan CLI cross-check.",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    report = run_benchmark(
        HarnessWorkloadConfig(
            chains=max(1, args.chains),
            generations_per_chain=max(2, args.generations),
            iterations=max(1, args.iterations),
            compaction_guard_dir=args.compaction_guard_dir,
            reviewlatch_dir=args.reviewlatch_dir,
        )
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_markdown(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
