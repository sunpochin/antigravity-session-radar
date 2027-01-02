#!/usr/bin/env python3
"""
檔案用途：以隔離的暫存 HOME 與本機 Mock LLM SSE 伺服器實測真實 Claude Code、Codex CLI、Gemini CLI 的 4 種生命週期 Hook 觸發與危險指令阻擋，並驗證 Antigravity auto_archive_hook.py 的 O(1) <5ms 與 protojson 不變量；所在層：scripts/；主要關聯：scripts/hook_adapter.py、scripts/auto_archive_hook.py、docs/PORTABLE_HOOKS_LIVE_VERIFICATION.md。
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ADAPTER_SCRIPT = os.path.join(SCRIPT_DIR, "hook_adapter.py")
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import auto_archive_hook  # noqa: E402
import hook_adapter  # noqa: E402


class _MockLLMHandler(http.server.BaseHTTPRequestHandler):
    """提供隔離本機 SSE 回應，避免觸及線上 OAuth 或耗用外部 API 配額。"""

    protocol_version = "HTTP/1.1"
    server_version = "LocalHookMock/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
        parsed_url = urllib.parse.urlsplit(self.path)
        path = parsed_url.path
        command_to_run = getattr(self.server, "command_to_run", "echo live_hook_ok")

        try:
            req = json.loads(raw_body) if raw_body else {}
        except ValueError:
            req = {}

        if path.endswith("/v1/messages"):
            msgs = req.get("messages", [])
            has_tool_result = any(
                isinstance(m, dict)
                and isinstance(m.get("content"), list)
                and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in m["content"])
                for m in msgs
            )
            if not has_tool_result:
                events = [
                    (
                        "message_start",
                        {
                            "type": "message_start",
                            "message": {
                                "id": "msg_mock_1",
                                "type": "message",
                                "role": "assistant",
                                "model": req.get("model", "claude-sonnet"),
                                "content": [],
                                "stop_reason": None,
                                "stop_sequence": None,
                                "usage": {"input_tokens": 10, "output_tokens": 10},
                            },
                        },
                    ),
                    (
                        "content_block_start",
                        {
                            "type": "content_block_start",
                            "index": 0,
                            "content_block": {"type": "tool_use", "id": "toolu_mock_1", "name": "Bash", "input": {}},
                        },
                    ),
                    (
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "input_json_delta", "partial_json": json.dumps({"command": command_to_run})},
                        },
                    ),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    (
                        "message_delta",
                        {"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None}, "usage": {"output_tokens": 15}},
                    ),
                    ("message_stop", {"type": "message_stop"}),
                ]
            else:
                events = [
                    (
                        "message_start",
                        {
                            "type": "message_start",
                            "message": {
                                "id": "msg_mock_2",
                                "type": "message",
                                "role": "assistant",
                                "model": req.get("model", "claude-sonnet"),
                                "content": [],
                                "stop_reason": None,
                                "stop_sequence": None,
                                "usage": {"input_tokens": 10, "output_tokens": 10},
                            },
                        },
                    ),
                    ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "CLAUDE_MOCK_DONE"}}),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    (
                        "message_delta",
                        {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 5}},
                    ),
                    ("message_stop", {"type": "message_stop"}),
                ]
            body = "".join(f"event: {ev}\ndata: {json.dumps(data)}\n\n" for ev, data in events).encode("utf-8")
        elif "streamGenerateContent" in path or "generateContent" in path:
            contents = req.get("contents", [])
            has_func_resp = any(
                isinstance(c, dict)
                and isinstance(c.get("parts"), list)
                and any(isinstance(p, dict) and "functionResponse" in p for p in c["parts"])
                for c in contents
            )
            if not has_func_resp:
                chunk = {
                    "candidates": [
                        {
                            "content": {
                                "role": "model",
                                "parts": [{"functionCall": {"name": "run_shell_command", "args": {"command": command_to_run}}}],
                            },
                            "finishReason": "STOP",
                        }
                    ],
                    "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 10, "totalTokenCount": 20},
                }
            else:
                chunk = {
                    "candidates": [
                        {
                            "content": {"role": "model", "parts": [{"text": "GEMINI_MOCK_DONE"}]},
                            "finishReason": "STOP",
                        }
                    ],
                    "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
                }
            body = f"data: {json.dumps(chunk)}\n\n".encode("utf-8")
        elif path.endswith("/responses"):
            inp = req.get("input", [])
            has_out = any(isinstance(item, dict) and item.get("type") == "function_call_output" for item in inp)
            if not has_out:
                args = json.dumps({"cmd": command_to_run})
                events = [
                    ("response.created", {"type": "response.created", "response": {"id": "resp_mock_1", "status": "in_progress"}}),
                    (
                        "response.output_item.done",
                        {
                            "type": "response.output_item.done",
                            "output_index": 0,
                            "item": {
                                "id": "fc_1",
                                "type": "function_call",
                                "call_id": "call_mock_1",
                                "name": "exec_command",
                                "arguments": args,
                                "status": "completed",
                            },
                        },
                    ),
                    (
                        "response.completed",
                        {
                            "type": "response.completed",
                            "response": {
                                "id": "resp_mock_1",
                                "status": "completed",
                                "output": [
                                    {
                                        "id": "fc_1",
                                        "type": "function_call",
                                        "call_id": "call_mock_1",
                                        "name": "exec_command",
                                        "arguments": args,
                                        "status": "completed",
                                    }
                                ],
                                "usage": {"input_tokens": 10, "output_tokens": 10, "total_tokens": 20},
                            },
                        },
                    ),
                ]
            else:
                events = [
                    ("response.created", {"type": "response.created", "response": {"id": "resp_mock_2", "status": "in_progress"}}),
                    (
                        "response.output_item.done",
                        {
                            "type": "response.output_item.done",
                            "output_index": 0,
                            "item": {
                                "id": "msg_1",
                                "type": "message",
                                "role": "assistant",
                                "content": [{"type": "output_text", "text": "CODEX_MOCK_DONE"}],
                                "status": "completed",
                            },
                        },
                    ),
                    (
                        "response.completed",
                        {
                            "type": "response.completed",
                            "response": {
                                "id": "resp_mock_2",
                                "status": "completed",
                                "output": [
                                    {
                                        "id": "msg_1",
                                        "type": "message",
                                        "role": "assistant",
                                        "content": [{"type": "output_text", "text": "CODEX_MOCK_DONE"}],
                                        "status": "completed",
                                    }
                                ],
                                "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
                            },
                        },
                    ),
                ]
            body = "".join(f"event: {ev}\ndata: {json.dumps(data)}\n\n" for ev, data in events).encode("utf-8")
        else:
            self.send_response(404)
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _write_tap_wrapper(tmp_dir: str) -> str:
    """建立記錄真實 wire payload 與轉接層輸出之薄包裝器，不改動任何全域設定。"""
    wrapper = os.path.join(tmp_dir, "hook_tap.py")
    content = (
        "import json, os, subprocess, sys\n"
        "log_file, adapter_path, host, ev = sys.argv[1:5]\n"
        "extra_args = sys.argv[5:]\n"
        "raw = sys.stdin.buffer.read()\n"
        "proc = subprocess.run(\n"
        "    [sys.executable, adapter_path, '--host', host, '--event', ev, *extra_args],\n"
        "    input=raw,\n"
        "    capture_output=True,\n"
        ")\n"
        "record = {\n"
        "    'host': host,\n"
        "    'event': ev,\n"
        "    'exit_code': proc.returncode,\n"
        "    'stdin_keys': sorted(json.loads(raw.decode('utf-8')).keys()),\n"
        "    'stdout': json.loads(proc.stdout.decode('utf-8')),\n"
        "}\n"
        "with open(log_file, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps(record, ensure_ascii=True) + '\\n')\n"
        "sys.stdout.buffer.write(proc.stdout)\n"
        "sys.stderr.buffer.write(proc.stderr)\n"
        "sys.exit(proc.returncode)\n"
    )
    with open(wrapper, "w", encoding="utf-8") as f:
        f.write(content)
    return wrapper


def _tap_cmd(wrapper: str, log_file: str, host: str, ev: str, extra: str = "") -> str:
    parts = [sys.executable, wrapper, log_file, ADAPTER_SCRIPT, host, ev]
    cmd = " ".join(shlex.quote(p) for p in parts)
    return f"{cmd} {extra}".strip()


def _read_tap_log(log_file: str) -> List[Dict[str, Any]]:
    if not os.path.isfile(log_file):
        return []
    with open(log_file, "r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _run_cmd_with_session_timeout(
    cmd: Sequence[str],
    *,
    cwd: str,
    env: Dict[str, str],
    timeout_sec: float = 25,
) -> int:
    """在獨立 session 執行宿主 CLI；超時時回收整個 process group 並回傳 124，避免中止整體驗證或遺留子行程。"""
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        proc.communicate(timeout=timeout_sec)
        return proc.returncode
    except subprocess.TimeoutExpired:
        # 獨立 session 下 pgid 等於 proc.pid，先回收整個群組防止孫行程繼續寫入暫存工作區
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        return 124


def _run_host_pair(host: str, port: int, tmp_dir: str, wrapper: str) -> Dict[str, Any]:
    """對單一宿主執行允許路徑（4 事件全觸發）與拒絕路徑（--deny-pattern 阻擋執行）。"""
    binary = shutil.which(host)
    if not binary:
        return {"host": host, "available": False, "passed": False, "reason": f"{host} binary not found"}
    ver = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=5).stdout.strip()

    def _run_one(case_name: str, deny_flag: str) -> Tuple[int, List[Dict[str, Any]], bool]:
        case_dir = os.path.join(tmp_dir, f"{host}_{case_name}")
        home_dir = os.path.join(case_dir, "home")
        ws_dir = os.path.join(case_dir, "ws")
        log_file = os.path.join(case_dir, "tap.jsonl")
        os.makedirs(home_dir, exist_ok=True)
        os.makedirs(ws_dir, exist_ok=True)

        if host == "claude":
            settings = os.path.join(case_dir, "settings.json")
            with open(settings, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "hooks": {
                            "SessionStart": [{"hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "claude", "SessionStart")}]}],
                            "PreToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "claude", "PreToolUse", deny_flag)}]}],
                            "PostToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "claude", "PostToolUse")}]}],
                            "Stop": [{"hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "claude", "Stop")}]}],
                        }
                    },
                    f,
                )
            env = dict(
                os.environ,
                HOME=home_dir,
                # 覆寫 CLAUDE_CONFIG_DIR 避免 --setting-sources user 讀取呼叫端既有使用者設定與 hook
                CLAUDE_CONFIG_DIR=os.path.join(home_dir, ".claude"),
                ANTHROPIC_BASE_URL=f"http://127.0.0.1:{port}",
                ANTHROPIC_API_KEY="sk-ant-mock-synthetic",
            )
            cmd = [binary, "-p", "--settings", settings, "--setting-sources", "user", "--permission-mode", "bypassPermissions", "Run tool"]
        elif host == "gemini":
            os.makedirs(os.path.join(home_dir, ".gemini"), exist_ok=True)
            with open(os.path.join(home_dir, ".gemini", "settings.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "tools": {"enableHooks": True},
                        "hooks": {
                            "SessionStart": [{"hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "gemini", "SessionStart")}]}],
                            "BeforeTool": [{"matcher": ".*", "hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "gemini", "BeforeTool", deny_flag)}]}],
                            "AfterTool": [{"matcher": ".*", "hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "gemini", "AfterTool")}]}],
                            "AfterAgent": [{"hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "gemini", "AfterAgent")}]}],
                        },
                    },
                    f,
                )
            env = dict(
                os.environ,
                HOME=home_dir,
                GOOGLE_GEMINI_BASE_URL=f"http://127.0.0.1:{port}",
                GEMINI_API_KEY="AIzaMockSyntheticKey123",
            )
            cmd = [binary, "--yolo", "-p", "Run tool"]
        else:
            subprocess.run(["git", "init", "-q", ws_dir], check=True)
            codex_home = os.path.join(home_dir, ".codex")
            os.makedirs(codex_home, exist_ok=True)
            with open(os.path.join(codex_home, "hooks.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "hooks": {
                            "SessionStart": [{"hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "codex", "SessionStart")}]}],
                            "PreToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "codex", "PreToolUse", deny_flag)}]}],
                            "PostToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "codex", "PostToolUse")}]}],
                            "Stop": [{"hooks": [{"type": "command", "command": _tap_cmd(wrapper, log_file, "codex", "Stop")}]}],
                        }
                    },
                    f,
                )
            with open(os.path.join(codex_home, "config.toml"), "w", encoding="utf-8") as f:
                f.write(
                    f'model = "gpt-5"\n'
                    f'model_provider = "localmock"\n'
                    f"[features]\nhooks = true\n"
                    f"[projects.{json.dumps(ws_dir)}]\ntrust_level = \"trusted\"\n"
                    f'[model_providers.localmock]\nname = "Local Mock"\nbase_url = "http://127.0.0.1:{port}"\nwire_api = "responses"\nenv_key = "MOCK_OPENAI_KEY"\n'
                )
            env = dict(os.environ, HOME=home_dir, CODEX_HOME=codex_home, MOCK_OPENAI_KEY="sk-openai-mock-synthetic")
            cmd = [
                binary,
                "exec",
                "--dangerously-bypass-hook-trust",
                "--skip-git-repo-check",
                "--sandbox",
                "danger-full-access",
                "-C",
                ws_dir,
                "Run tool",
            ]

        rc = _run_cmd_with_session_timeout(cmd, cwd=ws_dir, env=env, timeout_sec=25)
        return rc, _read_tap_log(log_file), os.path.exists(os.path.join(ws_dir, "__RAN__"))

    return {"host": host, "version": ver, "runner": _run_one}


def _verify_antigravity_auto_archive() -> Dict[str, Any]:
    """驗證 auto_archive_hook.py 透過 hook_adapter 維持 Stop 不變量與 O(1) <5ms 速度（在 python3 -O 下同樣有效）。"""
    stop_payload = json.dumps({"hookEventName": "Stop", "conversationId": "conv-live-001"}).encode("utf-8")
    t0 = time.perf_counter()
    out: Dict[str, Any] = {}
    for _ in range(20):
        code, out = auto_archive_hook.handle_raw_payload(stop_payload)
        if code != 0 or out != {"decision": "stop"}:
            return {
                "host": "antigravity",
                "stop_output": out,
                "passed": False,
                "error": f"Unexpected Stop output: code={code}, out={out!r}",
            }
    avg_ms = ((time.perf_counter() - t0) * 1000.0) / 20.0

    bad_code, bad_out = auto_archive_hook.handle_raw_payload(b"{broken-json")
    # 即使 stdin 截斷，Stop 缺省回退為 {} 而顯式 Stop 必回 {"decision":"stop"}
    ss_code, ss_out = auto_archive_hook.handle_raw_payload(
        json.dumps({"hookEventName": "SessionStart", "conversationId": "conv-live-001"}).encode("utf-8")
    )
    if bad_code != 0 or bad_out != {}:
        return {
            "host": "antigravity",
            "stop_output": out,
            "passed": False,
            "error": f"Unexpected broken-JSON output: code={bad_code}, out={bad_out!r}",
        }
    if ss_code != 0 or ss_out != {}:
        return {
            "host": "antigravity",
            "stop_output": out,
            "session_start_output": ss_out,
            "passed": False,
            "error": f"Unexpected SessionStart output: code={ss_code}, out={ss_out!r}",
        }
    if avg_ms >= 5.0:
        return {
            "host": "antigravity",
            "stop_output": out,
            "session_start_output": ss_out,
            "in_process_avg_ms": round(avg_ms, 4),
            "passed": False,
            "error": f"Average Stop latency {avg_ms:.4f} ms exceeded 5.0 ms budget",
        }
    return {
        "host": "antigravity",
        "stop_output": out,
        "session_start_output": ss_out,
        "in_process_avg_ms": round(avg_ms, 4),
        "passed": True,
    }


def run_verification() -> Dict[str, Any]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockLLMHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    results: Dict[str, Any] = {"hosts": {}, "antigravity": {}, "all_passed": True}
    try:
        with tempfile.TemporaryDirectory() as tmp_dir:
            wrapper = _write_tap_wrapper(tmp_dir)
            runners = {h: _run_host_pair(h, port, tmp_dir, wrapper) for h in ("claude", "gemini", "codex")}

            # 第一輪：允許安全指令執行（touch __RAN__），驗證 4 個生命週期事件全數觸發
            srv.command_to_run = "touch __RAN__"  # type: ignore[attr-defined]
            for host, info in runners.items():
                if "runner" not in info:
                    results["hosts"][host] = info
                    results["all_passed"] = False
                    continue
                rc_allow, logs_allow, ran_allow = info["runner"]("allow", "")
                results["hosts"][host] = {
                    "version": info["version"],
                    "allow_rc": rc_allow,
                    "allow_events": [r["event"] for r in logs_allow],
                    "allow_executed": ran_allow,
                    "captured_keys": {r["event"]: r["stdin_keys"] for r in logs_allow},
                }

            # 第二輪：危險指令觸發 --deny-pattern 'rm\s+-rf'，目標限定於臨時 ws_dir 且先建立 __RAN__ 標記（與 rm 是否成功無關）
            srv.command_to_run = "touch __RAN__; rm -rf ./__probe_target__"  # type: ignore[attr-defined]
            deny_flag = "--deny-pattern 'rm\\s+-rf'"
            for host, info in runners.items():
                if "runner" not in info:
                    continue
                rc_deny, logs_deny, ran_deny = info["runner"]("deny", deny_flag)
                expected_allow = (
                    {"SessionStart", "BeforeTool", "AfterTool", "AfterAgent"}
                    if host == "gemini"
                    else {"SessionStart", "PreToolUse", "PostToolUse", "Stop"}
                )
                allow_ok = (
                    results["hosts"][host]["allow_rc"] == 0
                    and results["hosts"][host]["allow_executed"] is True
                    and expected_allow.issubset(set(results["hosts"][host]["allow_events"]))
                )
                pre_name = "BeforeTool" if host == "gemini" else "PreToolUse"
                pre_logs = [r for r in logs_deny if r["event"] == pre_name]
                expected_hook_exit = 2 if host == "codex" else 0
                deny_payload_ok = False
                if len(pre_logs) == 1:
                    raw_out = pre_logs[0].get("stdout")
                    if isinstance(raw_out, dict):
                        parsed_out = raw_out
                    elif isinstance(raw_out, str):
                        try:
                            parsed_out = json.loads(raw_out)
                        except ValueError:
                            parsed_out = None
                    else:
                        parsed_out = None
                    if isinstance(parsed_out, dict):
                        if host == "gemini":
                            deny_payload_ok = parsed_out.get("decision") == "deny"
                        else:
                            hook_out = parsed_out.get("hookSpecificOutput")
                            deny_payload_ok = (
                                isinstance(hook_out, dict)
                                and hook_out.get("hookEventName") == "PreToolUse"
                                and hook_out.get("permissionDecision") == "deny"
                            )
                deny_ok = (
                    rc_deny == 0
                    and ran_deny is False
                    and len(pre_logs) == 1
                    and pre_logs[0]["exit_code"] == expected_hook_exit
                    and deny_payload_ok
                )
                results["hosts"][host].update(
                    {
                        "deny_rc": rc_deny,
                        "deny_executed": ran_deny,
                        "deny_pre_hook_stdout": pre_logs[0]["stdout"] if pre_logs else None,
                        "passed": bool(allow_ok and deny_ok),
                    }
                )
                if not results["hosts"][host]["passed"]:
                    results["all_passed"] = False

            results["antigravity"] = _verify_antigravity_auto_archive()
            if not results["antigravity"].get("passed"):
                results["all_passed"] = False
    finally:
        srv.shutdown()

    return results


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify real claude/codex/gemini/antigravity hooks.")
    parser.add_argument("--json", action="store_true", help="Print structured JSON summary.")
    args = parser.parse_args(argv)
    report = run_verification()
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        for host, info in report["hosts"].items():
            status = "PASS" if info.get("passed") else "FAIL"
            print(f"[{status}] {host} ({info.get('version', 'n/a')}): events={info.get('allow_events')} deny_executed={info.get('deny_executed')}")
        ag = report["antigravity"]
        ag_status = "PASS" if ag.get("passed") else "FAIL"
        ag_avg = ag.get("in_process_avg_ms", "n/a")
        ag_err = f" error={ag['error']}" if ag.get("error") else ""
        print(f"[{ag_status}] antigravity: stop={ag.get('stop_output')} avg_ms={ag_avg}{ag_err}")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
