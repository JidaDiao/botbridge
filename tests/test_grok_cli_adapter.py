import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from gb_muse.dot_adapter import DotAdapter
from gb_muse.grok_cli_adapter import (
    GrokCliAdapter,
    MAX_MESSAGE_BYTES,
    PROBE_INTERVAL_SECONDS,
    _bound_job_message,
    _bound_message,
    _message_parts,
    format_message,
    header_line,
    probe_cli,
    reconcile_via_cli,
    send_via_cli,
    valid_command,
    valid_target,
)
from gb_muse.ledger import Ledger
from gb_muse.muse_adapter import MuseAdapter
from gb_muse.router import Router
from gb_muse.server import Bridge, load as load_server_config, make_server

try:
    from test_routed_integration import MemoryServer
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_routed_integration import MemoryServer


def identifier():
    return secrets.token_hex(16)


def make_fake_gbot(directory, state_file):
    script = directory / "fake_gbot.py"
    script.write_text(
        f"""#!{sys.executable}
import json, os, sys, time
from pathlib import Path

state_path = Path({str(state_file)!r})
state = json.loads(state_path.read_text(encoding="utf-8"))
calls = state.setdefault("calls", [])
calls.append({{
    "argv": sys.argv[1:],
    "has_codex_thread_id": "CODEX_THREAD_ID" in os.environ,
}})
responses = state.setdefault("responses", [])
action = responses.pop(0) if responses else {{"rc": 0, "stdout": "{{}}"}}
state_path.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
if action.get("sleep"):
    time.sleep(action["sleep"])
if action.get("stdout") is not None:
    sys.stdout.write(action["stdout"])
    sys.stdout.flush()
if action.get("stderr") is not None:
    sys.stderr.write(action["stderr"])
    sys.stderr.flush()
sys.exit(action.get("rc", 0))
""",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


class GrokCliTransportTests(unittest.TestCase):
    bot_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state_file = self.root / "state.json"
        self.state_file.write_text(json.dumps({"calls": [], "responses": []}), encoding="utf-8")
        self.fake_gbot = make_fake_gbot(self.root, self.state_file)

    def queue_responses(self, *responses):
        state = json.loads(self.state_file.read_text(encoding="utf-8"))
        state["responses"].extend(responses)
        self.state_file.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")

    def recorded_calls(self):
        return json.loads(self.state_file.read_text(encoding="utf-8"))["calls"]

    def test_validation_and_formatting_and_truncation(self):
        self.assertTrue(valid_target("Botbridge"))
        self.assertTrue(valid_target(self.bot_uuid))
        for bad in ("", "   ", "-flag", " Botbridge", "bot\nname", "x" * 129, 123):
            self.assertFalse(valid_target(bad))
        self.assertTrue(valid_command("gbot"))
        self.assertTrue(valid_command("/home/user/.local/bin/gbot"))
        for bad in ("", " gbot", "gbot\n", "x" * 513, None):
            self.assertFalse(valid_command(bad))

        req_id = "a" * 32
        parent_id = "b" * 32
        inbound = format_message({
            "kind": "request", "source": "muse", "request_id": req_id,
            "reply_to": parent_id, "text": "请评估发布风险",
        })
        self.assertTrue(inbound.startswith(header_line({
            "kind": "request", "source": "muse", "request_id": req_id,
        })))
        self.assertIn("[来源：Muse] [新委托]", inbound)
        self.assertIn(f"[关联原请求：{parent_id}]", inbound)
        self.assertIn(f"--to muse --reply-to {req_id}", inbound)
        self.assertIn("grok-outbound.json", inbound)

        question = format_message({
            "kind": "reply", "source": "dot", "request_id": req_id,
            "reply_kind": "question", "text": "请补充预算",
        })
        self.assertIn("[来源：Dot] [反问]", question)
        self.assertIn(f"--to dot --reply-to {req_id}", question)

        notice = format_message({
            "kind": "notice", "source": "muse", "request_id": req_id,
            "reply_kind": "expired", "text": "投递超时",
        })
        self.assertIn("[来源：Muse] [投递超时]", notice)

        # Oversized payload truncates cleanly within byte bound while preserving header line.
        header = header_line({"kind": "request", "source": "muse", "request_id": req_id})
        oversized = header + "\n" + ("汉" * 30_000)
        bounded = _bound_message(oversized)
        self.assertLessEqual(len(bounded.encode("utf-8")), MAX_MESSAGE_BYTES)
        self.assertTrue(bounded.startswith(header))
        self.assertIn("正文过长已截断", bounded)

    def test_send_via_cli_classifications_dash_safety_env_hygiene_and_redaction(self):
        # Missing binary classifies as offline without raising.
        self.assertEqual(
            send_via_cli(str(self.root / "missing-gbot"), self.bot_uuid, "hi"),
            ("offline", None, "FileNotFoundError"),
        )

        self.queue_responses(
            # 1. Accepted with leading-dash message and CODEX_THREAD_ID stripped.
            {"rc": 0, "stdout": json.dumps({
                "delivery": "accepted", "exitCode": 0, "id": self.bot_uuid, "messageId": "t60u",
            })},
            # 2. Target UUID mismatch -> permanent failed.
            {"rc": 0, "stdout": json.dumps({
                "delivery": "accepted", "exitCode": 0, "id": "other-bot-id", "messageId": "t61u",
            })},
            # 3. Accepted without messageId -> unknown.
            {"rc": 0, "stdout": json.dumps({"delivery": "accepted", "exitCode": 0, "id": self.bot_uuid})},
            # 4. Delivery unknown with exitCode 0 (Temporal receipt not yet visible).
            {"rc": 0, "stdout": json.dumps({"delivery": "unknown", "exitCode": 0, "id": self.bot_uuid})},
            # 5. Delivery unknown with exitCode 1 (502/408 during SendGrokBotUserMessage).
            {"rc": 1, "stdout": json.dumps({
                "delivery": "unknown", "exitCode": 1,
                "error": "SendGrokBotUserMessage failed: 408 timeout Bearer supersecrettoken123",
            })},
            # 6. Process timeout -> unknown (never blind resend).
            {"rc": 0, "sleep": 0.4, "stdout": "{}"},
            # 7. Rejected due to expired desktop descriptor -> offline.
            {"rc": 1, "stdout": json.dumps({
                "delivery": "rejected", "exitCode": 1, "code": "EXPIRED_DESCRIPTOR",
                "error": "Grok Bot gateway descriptor expired",
            })},
            # 8. Rejected due to transient EnsureSandBox 503 -> retry.
            {"rc": 1, "stdout": json.dumps({
                "delivery": "rejected", "exitCode": 1,
                "error": "EnsureSandBox failed: 503 upstream unavailable",
            })},
            # 9. Rejected due to explicit refusal -> failed.
            {"rc": 1, "stdout": json.dumps({
                "delivery": "rejected", "exitCode": 1, "failureCode": "POLICY",
                "error": "SendGrokBotUserMessage refused: blocked",
            })},
            # 10. Rejected due to missing target -> failed.
            {"rc": 1, "stdout": json.dumps({
                "delivery": "rejected", "exitCode": 1,
                "error": "No bot or group matches \"MissingBot\"",
            })},
            # 11. Rejected due to HTTP 400 -> failed.
            {"rc": 1, "stdout": json.dumps({
                "delivery": "rejected", "exitCode": 1,
                "error": "SendGrokBotUserMessage failed: 400 invalid request",
            })},
            # 12. Corrupted non-JSON crash -> unknown (conservative, avoid duplicate send).
            {"rc": 1, "stdout": "unexpected crash", "stderr": "fatal"},
        )

        with patch.dict(os.environ, {"CODEX_THREAD_ID": "should-not-leak"}):
            self.assertEqual(
                send_via_cli(self.fake_gbot, self.bot_uuid, "--leading-dash body"),
                ("accepted", "t60u", None),
            )
        first_call = self.recorded_calls()[0]
        self.assertEqual(
            first_call["argv"],
            ["send", "--gateway", "--no-history", "--json", "--", self.bot_uuid, "--leading-dash body"],
        )
        self.assertFalse(first_call["has_codex_thread_id"])

        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x"), ("failed", None, "target_id_mismatch"))
        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x"), ("unknown", None, "missing_message_id"))
        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x"), ("unknown", None, "delivery_unknown"))

        outcome5, mid5, err5 = send_via_cli(self.fake_gbot, self.bot_uuid, "x")
        self.assertEqual((outcome5, mid5), ("unknown", None))
        self.assertNotIn("supersecrettoken123", err5)
        self.assertIn("[redacted]", err5)

        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x", timeout=0.1), ("unknown", None, "send_timeout"))
        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x"), ("offline", None, "EXPIRED_DESCRIPTOR"))
        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x")[0], "retry")
        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x")[0], "failed")
        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x")[0], "failed")
        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x")[0], "failed")
        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x")[0], "unknown")

    def test_reconcile_via_cli_and_probe_cli(self):
        header = "[来源：Muse] [新委托] [request_id：" + ("c" * 32) + "]"
        self.queue_responses(
            # 1. Matching user message entry found (assistant/send-message ignored).
            {"rc": 0, "stdout": json.dumps({
                "target": {"id": self.bot_uuid, "name": "Botbridge"},
                "transcript": {"entries": [
                    {"kind": "send-message", "id": "t70s0", "message": {"content": header}},
                    {"kind": "message", "role": "user", "id": "t71u", "content": header + "\n正文"},
                ]},
            })},
            # 2. Only non-matching entries -> not_found.
            {"rc": 0, "stdout": json.dumps({
                "target": {"id": self.bot_uuid, "name": "Botbridge"},
                "transcript": {"entries": [
                    {"kind": "message", "role": "user", "id": "t72u", "content": "unrelated"},
                ]},
            })},
            # 3. Non-zero exit -> error.
            {"rc": 1, "stdout": json.dumps({"error": "gateway unreachable"})},
            # 4. Probe matches by UUID.
            {"rc": 0, "stdout": json.dumps([
                {"id": self.bot_uuid, "name": "Botbridge", "kind": "bot"},
                {"id": "other-id", "name": "Other", "kind": "bot"},
            ])},
            # 5. Probe detects ambiguous case-insensitive name.
            {"rc": 0, "stdout": json.dumps([
                {"id": "id-1", "name": "botbridge", "kind": "bot"},
                {"id": "id-2", "name": "BOTBRIDGE", "kind": "bot"},
            ])},
            # 6. Probe detects missing target.
            {"rc": 0, "stdout": json.dumps([{"id": "other-id", "name": "Other", "kind": "bot"}])},
            # 7. Probe handles non-zero exit.
            {"rc": 1, "stderr": "Secret Service locked"},
        )

        self.assertEqual(reconcile_via_cli(self.fake_gbot, self.bot_uuid, header), ("found", "t71u", None))
        self.assertEqual(reconcile_via_cli(self.fake_gbot, self.bot_uuid, header), ("not_found", None, None))
        self.assertEqual(reconcile_via_cli(self.fake_gbot, self.bot_uuid, header), ("error", None, "gateway unreachable"))

        self.assertEqual(
            probe_cli(self.fake_gbot, self.bot_uuid),
            {"connected": True, "bot_id": self.bot_uuid, "bot_name": "Botbridge", "error": None},
        )
        self.assertEqual(
            probe_cli(self.fake_gbot, "Botbridge"),
            {"connected": False, "bot_id": None, "bot_name": None, "error": "target_ambiguous"},
        )
        self.assertEqual(
            probe_cli(self.fake_gbot, "Botbridge"),
            {"connected": False, "bot_id": None, "bot_name": None, "error": "target_not_found"},
        )
        self.assertEqual(
            probe_cli(self.fake_gbot, self.bot_uuid),
            {"connected": False, "bot_id": None, "bot_name": None, "error": "Secret Service locked"},
        )

    def test_transport_edge_cases_redaction_long_errors_utf8_uuid_case_and_strict_header(self):
        upper_uuid = self.bot_uuid.upper()
        header = "[来源：Muse] [新委托] [request_id：" + ("d" * 32) + "]"
        long_prefix = "x" * 150
        self.queue_responses(
            # 1. Long >120-char rejected error with trailing 503 still classifies as retry.
            {"rc": 1, "stdout": json.dumps({
                "delivery": "rejected", "exitCode": 1,
                "error": f"{long_prefix} EnsureSandBox failed: 503 upstream unavailable",
            })},
            # 2. Keychain "not permitted" classifies as offline (not permanent failed).
            {"rc": 1, "stdout": json.dumps({
                "delivery": "rejected", "exitCode": 1,
                "error": "Operation not permitted accessing Keychain",
            })},
            # 3. Non-JSON 404 "not found" stays unknown (never resends blindly as offline).
            {"rc": 1, "stdout": "<html>404 Not Found</html>", "stderr": "upstream error"},
            # 4. Uppercase UUID target matches lowercase returned id without target_id_mismatch.
            {"rc": 0, "stdout": json.dumps({
                "delivery": "accepted", "exitCode": 0, "id": self.bot_uuid.lower(), "messageId": "t90u",
            })},
            # 5. JSON-quoted secret, x-anyrun-port-token, target UUID, and command path are redacted.
            {"rc": 1, "stdout": json.dumps({
                "delivery": "rejected", "exitCode": 1,
                "error": (
                    f'{self.fake_gbot}: No bot matches "{upper_uuid}" '
                    '{"token": "eyJhbGciOiJIUzI1NiJ9"} x-anyrun-port-token: portsecret999'
                ),
            })},
            # 6. Probe accepts uppercase UUID against lowercase bot list id.
            {"rc": 0, "stdout": json.dumps([
                {"id": self.bot_uuid.lower(), "name": "Botbridge", "kind": "bot"},
            ])},
            # 7. Reconcile ignores quoted header on non-first line; requires canonical first line.
            {"rc": 0, "stdout": json.dumps({
                "target": {"id": self.bot_uuid, "name": "Botbridge"},
                "transcript": {"entries": [
                    {"kind": "message", "role": "user", "id": "t91u",
                     "content": f"老板引用了旧消息：\n{header}\n正文"},
                ]},
            })},
            # 8. Reconcile matches canonical first line even with leading whitespace.
            {"rc": 0, "stdout": json.dumps({
                "target": {"id": self.bot_uuid, "name": "Botbridge"},
                "transcript": {"entries": [
                    {"kind": "message", "role": "user", "id": "t92u",
                     "content": f"\n{header}\n真实委托正文"},
                ]},
            })},
        )

        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x")[0], "retry")
        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x")[0], "offline")
        self.assertEqual(send_via_cli(self.fake_gbot, self.bot_uuid, "x")[0], "unknown")
        self.assertEqual(send_via_cli(self.fake_gbot, upper_uuid, "x"), ("accepted", "t90u", None))

        outcome5, _, err5 = send_via_cli(self.fake_gbot, upper_uuid, "x")
        self.assertEqual(outcome5, "failed")
        for leaked in (self.fake_gbot, upper_uuid, self.bot_uuid.lower(), "eyJhbGciOiJIUzI1NiJ9", "portsecret999"):
            self.assertNotIn(leaked, err5)
        self.assertIn("[redacted]", err5)

        self.assertEqual(
            probe_cli(self.fake_gbot, upper_uuid),
            {"connected": True, "bot_id": self.bot_uuid.lower(), "bot_name": "Botbridge", "error": None},
        )
        self.assertEqual(reconcile_via_cli(self.fake_gbot, self.bot_uuid, header), ("not_found", None, None))
        self.assertEqual(reconcile_via_cli(self.fake_gbot, self.bot_uuid, header), ("found", "t92u", None))

        # Invalid UTF-8 bytes from subprocess do not raise UnicodeDecodeError.
        bad_utf8 = self.root / "bad_utf8.py"
        bad_utf8.write_text(
            f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(b'\\xff\\xfe invalid')\nsys.exit(1)\n",
            encoding="utf-8",
        )
        bad_utf8.chmod(bad_utf8.stat().st_mode | stat.S_IXUSR)
        self.assertEqual(send_via_cli(str(bad_utf8), self.bot_uuid, "x")[0], "unknown")
        self.assertEqual(reconcile_via_cli(str(bad_utf8), self.bot_uuid, header)[0], "error")
        self.assertFalse(probe_cli(str(bad_utf8), self.bot_uuid)["connected"])

    def test_bound_job_message_preserves_header_and_reply_instructions(self):
        req_id = "f" * 32
        parent_id = "e" * 32
        short_jobs = [
            {"kind": "request", "source": "muse", "request_id": req_id, "text": "短正文"},
            {"kind": "request", "source": "dot", "request_id": req_id, "reply_to": parent_id, "text": "带父请求"},
            {"kind": "reply", "source": "muse", "request_id": req_id, "reply_kind": "answer", "text": "答复"},
            {"kind": "reply", "source": "dot", "request_id": req_id, "reply_kind": "question", "text": "反问"},
            {"kind": "notice", "source": "muse", "request_id": req_id, "reply_kind": "expired", "text": "通知"},
        ]
        for job in short_jobs:
            self.assertEqual("".join(_message_parts(job)), format_message(job))
            self.assertEqual(_bound_job_message(job), format_message(job))

        long_req = {
            "kind": "request",
            "source": "muse",
            "request_id": req_id,
            "reply_to": parent_id,
            "text": "汉" * 30_000,
        }
        bounded_req = _bound_job_message(long_req)
        self.assertLessEqual(len(bounded_req.encode("utf-8")), MAX_MESSAGE_BYTES)
        self.assertTrue(bounded_req.startswith(header_line(long_req)))
        self.assertIn(f"[关联原请求：{parent_id}]", bounded_req)
        self.assertIn("正文过长已截断", bounded_req)
        self.assertIn("grok-outbound.json", bounded_req)
        self.assertIn(f"--to muse --reply-to {req_id}", bounded_req)

        long_question = {
            "kind": "reply",
            "source": "dot",
            "request_id": req_id,
            "reply_kind": "question",
            "text": "测" * 30_000,
        }
        bounded_q = _bound_job_message(long_question)
        self.assertLessEqual(len(bounded_q.encode("utf-8")), MAX_MESSAGE_BYTES)
        self.assertTrue(bounded_q.startswith(header_line(long_question)))
        self.assertIn("正文过长已截断", bounded_q)
        self.assertIn(f"--to dot --reply-to {req_id}", bounded_q)

        # Extreme prefix/suffix overflow still respects MAX_MESSAGE_BYTES via _bound_message fallback.
        extreme_job = {
            "kind": "request",
            "source": "muse",
            "request_id": req_id,
            "reply_to": "x" * 70_000,
            "text": "body",
        }
        bounded_extreme = _bound_job_message(extreme_job)
        self.assertLessEqual(len(bounded_extreme.encode("utf-8")), MAX_MESSAGE_BYTES)

    def test_reconcile_via_cli_after_cursor_and_full_fallback(self):
        header = "[来源：Muse] [新委托] [request_id：" + ("c" * 32) + "]"
        self.queue_responses(
            # 1. Incremental --after hit -> returns immediately on 1st call.
            {"rc": 0, "stdout": json.dumps({
                "target": {"id": self.bot_uuid, "name": "Botbridge"},
                "transcript": {"entries": [
                    {"kind": "message", "role": "user", "id": "t51u", "content": header + "\n正文"},
                ]},
            })},
            # 2. Incremental --after not_found -> falls back to full query and finds entry.
            {"rc": 0, "stdout": json.dumps({
                "target": {"id": self.bot_uuid, "name": "Botbridge"},
                "transcript": {"entries": []},
            })},
            {"rc": 0, "stdout": json.dumps({
                "target": {"id": self.bot_uuid, "name": "Botbridge"},
                "transcript": {"entries": [
                    {"kind": "message", "role": "user", "id": "t52u", "content": header + "\n全量命中"},
                ]},
            })},
            # 3. Incremental --after error -> falls back to full query and finds entry.
            {"rc": 1, "stdout": json.dumps({"error": "cursor expired"})},
            {"rc": 0, "stdout": json.dumps({
                "target": {"id": self.bot_uuid, "name": "Botbridge"},
                "transcript": {"entries": [
                    {"kind": "message", "role": "user", "id": "t53u", "content": header + "\n回退命中"},
                ]},
            })},
            # 4. Unsafe after_id skips --after and executes single full query.
            {"rc": 0, "stdout": json.dumps({
                "target": {"id": self.bot_uuid, "name": "Botbridge"},
                "transcript": {"entries": [
                    {"kind": "message", "role": "user", "id": "t54u", "content": header + "\n直接全量"},
                ]},
            })},
        )

        self.assertEqual(
            reconcile_via_cli(self.fake_gbot, self.bot_uuid, header, after_id="t50u"),
            ("found", "t51u", None),
        )
        calls = self.recorded_calls()
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            calls[0]["argv"],
            ["thread", "--gateway", "--no-history", "--after", "t50u", "--limit", "120", "--json", "--", self.bot_uuid],
        )

        self.assertEqual(
            reconcile_via_cli(self.fake_gbot, self.bot_uuid, header, after_id="t50u"),
            ("found", "t52u", None),
        )
        calls = self.recorded_calls()
        self.assertEqual(len(calls), 3)
        self.assertEqual(
            calls[2]["argv"],
            ["thread", "--gateway", "--no-history", "--limit", "120", "--json", "--", self.bot_uuid],
        )

        self.assertEqual(
            reconcile_via_cli(self.fake_gbot, self.bot_uuid, header, after_id="t50u"),
            ("found", "t53u", None),
        )
        calls = self.recorded_calls()
        self.assertEqual(len(calls), 5)
        self.assertEqual(
            calls[4]["argv"],
            ["thread", "--gateway", "--no-history", "--limit", "120", "--json", "--", self.bot_uuid],
        )

        self.assertEqual(
            reconcile_via_cli(self.fake_gbot, self.bot_uuid, header, after_id="-bad"),
            ("found", "t54u", None),
        )
        calls = self.recorded_calls()
        self.assertEqual(len(calls), 6)
        self.assertNotIn("--after", calls[5]["argv"])


class GrokCliIntegrationTests(unittest.TestCase):
    muse_token = "m" * 48
    grok_token = "g" * 48
    mcp_key = "d" * 48
    session_id = "11111111-2222-4333-8444-555555555555"
    grok_target = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    callback = "https://connectors.api.openai.com/events"

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.timestamp = 1_760_000_000.0
        self.dot_sent = []
        self.muse_sent = []
        self.muse_outcomes = []
        self.muse_connected = True
        self.grok_sent = []
        self.grok_outcomes = []
        self.grok_reconcile_calls = []
        self.grok_reconcile_outcomes = []
        self.grok_connected = True
        self.owner = identifier()
        self.configuration = {
            "chat": "muse-side-chat",
            "bot": "Botbridge",
            "public_base": "https://bridge.example.com",
            "webhook_url": "https://grok.example.com/wake",
            "webhook_key": "fixture-webhook-key",
            "muse_token_sha256": hashlib.sha256(self.muse_token.encode()).hexdigest(),
            "grok_send_token_sha256": hashlib.sha256(self.grok_token.encode()).hexdigest(),
            "dot_mcp_key": self.mcp_key,
            "muse_gadget": {"enabled": True, "session_id": self.session_id},
            "grok_cli": {"enabled": True, "target": self.grok_target},
        }
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True)

    def now(self):
        return self.timestamp

    def open_bridge(self, *, muse_enabled=True, grok_cli_enabled=True, grok_target=None):
        active_target = grok_target or self.grok_target
        self.ledger = Ledger(self.directory / "legacy.sqlite3", self.configuration["chat"],
                             self.configuration["bot"], now=self.now)
        self.ledger.recover()
        self.bridge = Bridge(self.configuration, self.ledger)
        self.router = Router(
            self.directory / "routes.sqlite3", self.ledger, self.bridge.notify,
            now=self.now, wait_slots=self.bridge.routed_waiters,
            muse_enabled=muse_enabled,
            muse_session_id=self.session_id if muse_enabled else None,
            grok_cli_enabled=grok_cli_enabled,
            grok_cli_target=active_target if grok_cli_enabled else None,
            grok_cli_command="gbot" if grok_cli_enabled else None,
        )
        self.dot = DotAdapter(self.router, self.directory / "dot.sqlite3", self.mcp_key,
                              deliver=self.deliver_dot, now=self.now)
        self.muse = MuseAdapter(self.router, self.session_id, deliver=self.deliver_muse,
                                probe=self.probe_muse, now=self.now) if muse_enabled else None
        self.grok_cli = GrokCliAdapter(
            self.router, active_target,
            deliver=self.deliver_grok, reconcile=self.reconcile_grok,
            probe=self.probe_grok, now=self.now,
        ) if grok_cli_enabled else None
        self.bridge.router = self.router
        self.bridge.dot = self.dot
        self.bridge.muse = self.muse
        self.bridge.grok_cli = self.grok_cli
        with patch("gb_muse.server.ThreadingHTTPServer", MemoryServer):
            self.server = make_server(self.bridge, 0)

    def deliver_dot(self, url, _secret, subscription_id, event_id, body):
        if body.get("type") == "verification":
            return 200, {"challenge": body["challenge"]}
        self.dot_sent.append((url, subscription_id, event_id, body))
        return 204, None

    def deliver_muse(self, _socket_path, session_id, message):
        self.muse_sent.append((session_id, message))
        if self.muse_outcomes:
            return self.muse_outcomes.pop(0)
        return "accepted", "muse-msg-" + str(len(self.muse_sent)), None

    def probe_muse(self, _socket_path):
        if self.muse_connected:
            return {"connected": True, "muse_name": "测试Muse", "error": None}
        return {"connected": False, "muse_name": None, "error": "not_connected"}

    def deliver_grok(self, _command, target, message):
        self.grok_sent.append((target, message))
        if self.grok_outcomes:
            return self.grok_outcomes.pop(0)
        return "accepted", "t" + str(len(self.grok_sent)) + "u", None

    def reconcile_grok(self, _command, target, expected_header):
        self.grok_reconcile_calls.append((target, expected_header))
        if self.grok_reconcile_outcomes:
            return self.grok_reconcile_outcomes.pop(0)
        return "not_found", None, None

    def probe_grok(self, _command, target):
        if self.grok_connected:
            return {"connected": True, "bot_id": target, "bot_name": "Botbridge", "error": None}
        return {"connected": False, "bot_id": None, "bot_name": None, "error": "EXPIRED_DESCRIPTOR"}

    def http(self, method, path, body=None, *, role=None, headers=None):
        request_headers = {}
        if role == "muse":
            request_headers = {"Authorization": "Bearer " + self.muse_token,
                               "X-Bridge-Chat": self.configuration["chat"]}
        elif role == "grok":
            request_headers = {"Authorization": "Bearer " + self.grok_token}
        return self.server.request(method, path, {**request_headers, **(headers or {})}, body)

    def mcp(self, method, params=None):
        status, data = self.http("POST", self.dot.mcp_path, {
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {},
        })
        self.assertEqual(status, 200, data)
        return data

    def subscribe_dot(self):
        response = self.mcp("events/subscribe", {
            "name": "bridge.request.created",
            "arguments": {},
            "delivery": {"mode": "webhook", "url": self.callback,
                         "secret": "whsec_" + base64.b64encode(b"s" * 32).decode()},
            "ttlMs": 120_000,
        })
        self.assertIn("result", response)

    def test_six_way_dual_async_decoupled_flows_without_webhook(self):
        self.subscribe_dot()

        # 1. Muse -> Grok (dual async: intake returns muse_gadget, delivered via gbot send, no legacy wake)
        m2g = identifier()
        status, intake = self.http("POST", "/v2/requests",
                                   {"request_id": m2g, "to": "grok", "text": "请检查主分支提交"}, role="muse")
        self.assertEqual((status, intake["state"], intake["delivery"]), (200, "queued", "muse_gadget"))
        # Premature reply before CLI attempted delivery is rejected.
        status, premature = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "muse", "reply_to": m2g, "text": "过早回复",
        }, role="grok")
        self.assertEqual((status, premature["error"]), (409, "request_not_delivered"))

        # Legacy dispatch_grok does NOT touch CLI items and creates no Webhook wake.
        self.router.dispatch_grok()
        self.assertIsNone(self.ledger.next_wake())
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(self.grok_sent[-1][0], self.grok_target)
        self.assertIn(f"[来源：Muse] [新委托] [request_id：{m2g}]", self.grok_sent[-1][1])
        self.assertIn(f"--to muse --reply-to {m2g}", self.grok_sent[-1][1])

        # Wrong --to direction rejected with 409 reply_target_mismatch.
        status, wrong_dir = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "dot", "reply_to": m2g, "text": "错发给Dot",
        }, role="grok")
        self.assertEqual((status, wrong_dir["error"]), (409, "reply_target_mismatch"))

        # Grok replies 3 hours later (no reply timeout) -> idempotent save + queued for Muse push.
        self.timestamp += 3 * 3600
        self.router.maintenance()
        reply_id = identifier()
        reply_body = {"request_id": reply_id, "to": "muse", "reply_to": m2g, "text": "主分支检查全绿"}
        status, saved = self.http("POST", "/v2/requests", reply_body, role="grok")
        self.assertEqual((status, saved["state"], saved["duplicate"]), (200, "reply_saved", False))
        status, dup = self.http("POST", "/v2/requests", reply_body, role="grok")
        self.assertEqual((status, dup["state"], dup["duplicate"]), (200, "reply_saved", True))
        status, conflict = self.http("POST", "/v2/requests", {
            **reply_body, "request_id": identifier(), "text": "改口",
        }, role="grok")
        self.assertEqual((status, conflict["error"]), (409, "reply_already_saved"))
        # Grok can recover its reply receipt by reply_request_id.
        status, rec = self.http("GET", f"/v2/requests/{reply_id}", role="grok")
        self.assertEqual((status, rec), (200, {"request_id": reply_id, "reply_to": m2g, "state": "reply_saved"}))

        self.assertTrue(self.muse.dispatch())
        self.assertIn(f"[来源：Grok Bot] [答复] [request_id：{m2g}]", self.muse_sent[-1][1])
        self.assertIn("主分支检查全绿", self.muse_sent[-1][1])

        # Same-direction follow-up from Muse to Grok includes [关联原请求：...].
        followup = identifier()
        status, _ = self.http("POST", "/v2/requests", {
            "request_id": followup, "to": "grok", "reply_to": m2g, "text": "继续核对测试覆盖",
        }, role="muse")
        self.assertEqual(status, 200)
        self.assertTrue(self.grok_cli.dispatch())
        self.assertIn(f"[关联原请求：{m2g}]", self.grok_sent[-1][1])

        # 2. Dot -> Grok via CLI, Grok replies --to dot --reply-to
        d2g = identifier()
        tool_out = self.mcp("tools/call", {"name": "send_request", "arguments": {
            "to": "grok", "request_id": d2g, "text": "Dot 请 Grok 总结日志",
        }})["result"]
        self.assertFalse(tool_out["isError"])
        self.assertTrue(self.grok_cli.dispatch())
        self.assertIn(f"[来源：Dot] [新委托] [request_id：{d2g}]", self.grok_sent[-1][1])
        self.assertIn(f"--to dot --reply-to {d2g}", self.grok_sent[-1][1])
        status, saved_d = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "dot", "reply_to": d2g, "text": "日志无异常",
        }, role="grok")
        self.assertEqual((status, saved_d["state"]), (200, "reply_saved"))
        dot_res = self.mcp("tools/call", {"name": "get_result",
                                          "arguments": {"request_id": d2g}})["result"]["structuredContent"]
        self.assertEqual((dot_res["state"], dot_res["reply"]), ("answered", "日志无异常"))

        # 3. Grok -> Muse (async intake returns grok_cli, Muse reply pushes back to Grok main thread)
        g2m = identifier()
        status, g2m_intake = self.http("POST", "/v2/requests",
                                       {"request_id": g2m, "to": "muse", "text": "请确认上线窗口"}, role="grok")
        self.assertEqual((status, g2m_intake["state"], g2m_intake["delivery"]), (200, "queued", "grok_cli"))
        self.assertTrue(self.muse.dispatch())
        status, muse_ans = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "grok", "reply_to": g2m, "text": "今晚 22 点",
        }, role="muse")
        self.assertEqual((status, muse_ans["state"]), (200, "reply_saved"))
        # Strict mutual exclusion: GET hides reply while grok_outbox push is queued.
        status, polled = self.http("GET", f"/v2/requests/{g2m}?wait=4", role="grok")
        self.assertEqual((status, polled["delivery"], polled["grok_delivery"]), (200, "grok_cli", "queued"))
        self.assertNotIn("reply", polled)
        self.assertTrue(self.grok_cli.dispatch())
        self.assertIn(f"[来源：Muse] [答复] [request_id：{g2m}]", self.grok_sent[-1][1])
        self.assertIn("今晚 22 点", self.grok_sent[-1][1])

        # 4. Grok -> Dot (async intake returns grok_cli, late Dot reply pushes back to Grok main thread)
        self.subscribe_dot()
        g2d = identifier()
        status, g2d_intake = self.http("POST", "/v2/requests",
                                       {"request_id": g2d, "to": "dot", "text": "请复核架构文档"}, role="grok")
        self.assertEqual((status, g2d_intake["delivery"]), (200, "grok_cli"))
        self.dot.dispatch()
        event = self.dot_sent[-1][3]["data"]
        self.timestamp += 2 * 3600
        self.router.maintenance()
        reply_tool = self.mcp("tools/call", {"name": "submit_reply", "arguments": {
            "request_id": g2d, "reply_token": event["reply_token"], "reply": "两小时后复核通过",
        }})["result"]
        self.assertFalse(reply_tool["isError"], reply_tool)
        self.assertTrue(self.grok_cli.dispatch())
        self.assertIn(f"[来源：Dot] [答复] [request_id：{g2d}]", self.grok_sent[-1][1])
        self.assertIn("两小时后复核通过", self.grok_sent[-1][1])

        # Zero legacy Webhook wakes were ever created across all 4 directions.
        self.assertIsNone(self.ledger.next_wake())

    def test_mode_c_muse_degraded_with_grok_cli_allows_inbound_muse_reply_and_blocks_v1_submit(self):
        self.open_bridge(muse_enabled=False, grok_cli_enabled=True)

        # Strict mutual exclusion: legacy /v1/muse/submit is blocked when grok_cli is active.
        status, blocked = self.http("POST", "/v1/muse/submit", {
            "chat": self.configuration["chat"], "request_id": identifier(), "text": "旧通道",
        }, role="muse")
        self.assertEqual((status, blocked["error"]), (409, "grok_cli_mode_active"))

        # Grok still cannot initiate a NEW outbound request to muse when muse_gadget is off.
        status, denied = self.http("POST", "/v2/requests",
                                   {"request_id": identifier(), "to": "muse", "text": "主动发Muse"}, role="grok")
        self.assertEqual((status, denied["error"]), (403, "route_not_allowed"))

        # Muse sync request to Grok works, and Grok CAN reply with --to muse --reply-to <req>.
        req = identifier()
        status, intake = self.http("POST", "/v2/requests",
                                   {"request_id": req, "to": "grok", "text": "同步模式问Grok"}, role="muse")
        self.assertEqual(status, 200)
        self.assertNotIn("delivery", intake)
        self.assertTrue(self.grok_cli.dispatch())

        status, saved = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "muse", "reply_to": req, "text": "同步回填成功",
        }, role="grok")
        self.assertEqual((status, saved["state"]), (200, "reply_saved"))

        status, muse_got = self.http("GET", f"/v2/requests/{req}", role="muse")
        self.assertEqual((status, muse_got["state"], muse_got["reply"]), (200, "answered", "同步回填成功"))

    def test_unknown_delivery_never_resends_and_reconciles_via_thread_or_reply_or_expiry(self):
        # Case A: unknown -> thread reconcile not_found -> backoff -> found => delivered (only 1 send!)
        req1 = identifier()
        self.http("POST", "/v2/requests", {"request_id": req1, "to": "grok", "text": "核对恢复"}, role="muse")
        self.grok_outcomes = [("unknown", None, "send_timeout")]
        self.grok_reconcile_outcomes = [("not_found", None, None), ("found", "t88u", None)]

        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), 1)
        status, health = self.http("GET", "/v2/health", role="muse")
        self.assertEqual((status, health["grok_cli"]["queued"], health["grok_cli"]["uncertain"]), (200, 0, 1))
        self.assertEqual(health["queues"]["grok"]["queued"], 1)

        # Wait 5s -> 1st reconcile returns not_found -> stays uncertain, still NO second send!
        self.timestamp += 5
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), 1)
        self.assertEqual(len(self.grok_reconcile_calls), 1)

        # Even across bridge restart, uncertain item NEVER re-runs gbot send.
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True)
        self.timestamp += 6
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), 1)
        self.assertEqual(len(self.grok_reconcile_calls), 2)
        with closing(self.router.connect()) as db:
            row1 = db.execute("SELECT state FROM route_requests WHERE id=?", (req1,)).fetchone()
            box1 = db.execute("SELECT state, grok_message_id FROM grok_outbox WHERE request_id=?", (req1,)).fetchone()
        self.assertEqual((row1["state"], box1["state"], box1["grok_message_id"]), ("delivered", "delivered", "t88u"))

        # Case B: uncertain item answered directly by Grok converges outbox to delivered without more reconciles.
        req2 = identifier()
        self.http("POST", "/v2/requests", {"request_id": req2, "to": "grok", "text": "提前回信收敛"}, role="muse")
        self.grok_outcomes = [("unknown", None, "delivery_unknown")]
        self.assertTrue(self.grok_cli.dispatch())
        status, saved = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "muse", "reply_to": req2, "text": "已收到直接回复",
        }, role="grok")
        self.assertEqual((status, saved["state"]), (200, "reply_saved"))
        self.assertTrue(self.muse.dispatch())
        self.assertIn("已收到直接回复", self.muse_sent[-1][1])
        self.timestamp += 20
        self.assertFalse(self.grok_cli.dispatch())

        # Case C: uncertain item expires without thread match -> delivery_failed + Muse notice (no resend!).
        req3 = identifier()
        self.http("POST", "/v2/requests", {"request_id": req3, "to": "grok", "text": "超时未确认"}, role="muse")
        self.grok_outcomes = [("unknown", None, "send_timeout")]
        self.assertTrue(self.grok_cli.dispatch())
        sends_before_expiry = len(self.grok_sent)
        self.timestamp += self.router.delivery_seconds + 5
        self.router.maintenance()
        self.assertFalse(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), sends_before_expiry)
        status, failed = self.http("GET", f"/v2/requests/{req3}", role="muse")
        self.assertEqual((status, failed["state"], failed["error"]), (200, "delivery_failed", "grok_delivery_unknown"))
        self.assertTrue(self.muse.dispatch())
        self.assertIn("送达状态未确认", self.muse_sent[-1][1])

    def test_offline_retry_backoff_terminal_reply_fallback_and_hot_switches(self):
        self.subscribe_dot()

        # 1. Offline backoff preserves attempts=0 guard, then retry recovers cleanly.
        req = identifier()
        self.http("POST", "/v2/requests", {"request_id": req, "to": "grok", "text": "离线恢复测试"}, role="muse")
        self.grok_outcomes = [("offline", None, "EXPIRED_DESCRIPTOR"), ("retry", None, "http_503")]
        self.grok_connected = False
        self.assertTrue(self.grok_cli.dispatch())
        status, err = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "muse", "reply_to": req, "text": "离线偷答",
        }, role="grok")
        self.assertEqual((status, err["error"]), (409, "request_not_delivered"))

        status, health = self.http("GET", "/v2/health", role="muse")
        self.assertEqual(health["grok_cli"]["enabled"], True)
        self.assertEqual(health["grok_cli"]["connected"], False)
        self.assertEqual(health["grok_cli"]["last_error"], "EXPIRED_DESCRIPTOR")
        self.assertNotIn(self.grok_target, json.dumps(health))

        self.timestamp += 2
        self.assertTrue(self.grok_cli.dispatch())  # retry -> 2s backoff
        self.timestamp += 2
        self.grok_connected = True
        self.assertTrue(self.grok_cli.dispatch())  # accepted
        self.assertEqual(len(self.grok_sent), 3)

        # 2. Terminal Grok CLI reply push failure exposes reply on GET for grok recover fallback.
        g2d = identifier()
        self.http("POST", "/v2/requests", {"request_id": g2d, "to": "dot", "text": "兜底回包"}, role="grok")
        self.dot.dispatch()
        event = self.dot_sent[-1][3]["data"]
        self.mcp("tools/call", {"name": "submit_reply", "arguments": {
            "request_id": g2d, "reply_token": event["reply_token"], "reply": "重要回包内容",
        }})
        self.grok_outcomes = [("failed", None, "SendGrokBotUserMessage refused: blocked")]
        self.assertTrue(self.grok_cli.dispatch())
        status, fallback = self.http("GET", f"/v2/requests/{g2d}", role="grok")
        self.assertEqual((status, fallback["state"], fallback["grok_delivery"]), (200, "answered", "failed"))
        self.assertEqual(fallback["reply"], "重要回包内容")

        # 3. Target rebind fails old pending items so they never leak into a different bot.
        req_rebind = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_rebind, "to": "grok", "text": "换目标"}, role="muse")
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True, grok_target="OtherBot")
        self.assertFalse(self.grok_cli.dispatch())
        status, changed = self.http("GET", f"/v2/requests/{req_rebind}", role="muse")
        self.assertEqual((status, changed["state"], changed["error"]), (200, "delivery_failed", "target_changed"))

        # 4. Hot switch True -> False:
        #    - unattempted queued request hands off seamlessly to legacy Webhook;
        #    - uncertain request is NOT duplicated to Webhook;
        #    - queued reply for Grok becomes directly readable over GET when CLI is off.
        req_unattempted = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_unattempted, "to": "grok", "text": "未发出无缝接管"}, role="muse")
        req_uncertain = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_uncertain, "to": "grok", "text": "已发不重放"}, role="muse")
        # Claim & mark req_uncertain as uncertain while leaving req_unattempted at attempts=0.
        with closing(self.router.connect()) as db, db:
            db.execute("UPDATE grok_outbox SET state='uncertain', attempts=1 WHERE request_id=?", (req_uncertain,))
            db.execute("UPDATE route_requests SET attempts=1 WHERE id=?", (req_uncertain,))
        g2d_pending_reply = identifier()
        self.http("POST", "/v2/requests", {"request_id": g2d_pending_reply, "to": "dot", "text": "热切回包"}, role="grok")
        self.dot.dispatch()
        ev2 = self.dot_sent[-1][3]["data"]
        self.mcp("tools/call", {"name": "submit_reply", "arguments": {
            "request_id": g2d_pending_reply, "reply_token": ev2["reply_token"], "reply": "切回Webhook后可读",
        }})

        self.open_bridge(muse_enabled=True, grok_cli_enabled=False)
        status, health_off = self.http("GET", "/v2/health", role="muse")
        self.assertEqual(health_off["grok_cli"], {"enabled": False})

        # Unattempted item now dispatches through legacy Webhook.
        self.router.dispatch_grok()
        run = self.ledger.next_wake()
        self.assertIsNotNone(run)
        self.assertEqual(run["body"], "未发出无缝接管")
        # Uncertain item was marked delivery_failed and NEVER sent to Webhook.
        status, unc = self.http("GET", f"/v2/requests/{req_uncertain}", role="muse")
        self.assertEqual((status, unc["state"], unc["error"]), (200, "delivery_failed", "grok_cli_disabled"))
        # Pending Grok reply is immediately readable over GET when grok_cli is disabled.
        status, recovered_reply = self.http("GET", f"/v2/requests/{g2d_pending_reply}", role="grok")
        self.assertEqual((status, recovered_reply["state"], recovered_reply["reply"]),
                         (200, "answered", "切回Webhook后可读"))
        self.assertNotIn("delivery", recovered_reply)

        # 5. Hot switch False -> True while a legacy Webhook run is still active:
        #    in-flight Helper can still answer the old request while new requests go via CLI.
        with patch("gb_muse.server.post", return_value={"runUuid": "legacy-run"}):
            self.bridge.dispatch(run)
        pulled = self.http("POST", "/v1/grok/pull", {
            "wake": run["id"], "owner": self.owner, "pull_id": identifier(), "limit": 4,
        }, headers={"Authorization": "Bearer " + run["secret"]})[1]
        legacy_req_id = pulled["messages"][0]["request_id"]

        self.open_bridge(muse_enabled=True, grok_cli_enabled=True)
        ans_status, _ = self.http("POST", "/v1/grok/answer", {
            "wake": run["id"], "owner": self.owner, "request_id": legacy_req_id,
            "result_id": identifier(), "kind": "answer", "text": "旧Helper平滑收尾",
        }, headers={"Authorization": "Bearer " + run["secret"]})
        self.assertEqual(ans_status, 200)
        # Muse receives the in-flight legacy reply seamlessly.
        while self.muse.dispatch():
            pass
        self.assertTrue(any("旧Helper平滑收尾" in msg for _, msg in self.muse_sent))

    def test_server_config_validation_and_legacy_routes_db_migration(self):
        cfg_path = self.directory / "server.json"

        def write_cfg(data):
            cfg_path.write_text(json.dumps(data), encoding="utf-8")
            os.chmod(cfg_path, 0o600)

        base = {
            "public_base": "https://bridge.example.com",
            "webhook_url": "https://grok.example.com/wake",
            "webhook_key": "fixture-webhook-key",
            "chat": "muse-chat",
            "bot": "Botbridge",
            "muse_token_sha256": hashlib.sha256(self.muse_token.encode()).hexdigest(),
            "grok_send_token_sha256": hashlib.sha256(self.grok_token.encode()).hexdigest(),
            "dot_mcp_key": self.mcp_key,
        }
        write_cfg({**base, "grok_cli": {"enabled": True, "target": self.grok_target, "command": "/usr/local/bin/gbot"}})
        self.assertTrue(load_server_config(cfg_path)["grok_cli"]["enabled"])
        write_cfg({**base, "grok_cli": {"enabled": False}})
        self.assertFalse(load_server_config(cfg_path)["grok_cli"]["enabled"])

        for bad, pattern in (
            ({**base, "grok_cli": {"enabled": "yes", "target": "Botbridge"}}, "invalid_grok_cli_enabled"),
            ({**base, "grok_cli": {"enabled": True}}, "invalid_grok_cli_target"),
            ({**base, "grok_cli": {"enabled": True, "target": "-flag"}}, "invalid_grok_cli_target"),
            ({**base, "grok_cli": {"enabled": True, "target": "Botbridge", "command": " bad"}}, "invalid_grok_cli_command"),
            ({**base, "grok_cli": {"enabled": True, "target": "Botbridge", "extra": 1}}, "invalid_grok_cli"),
            ({k: v for k, v in base.items() if k not in ("dot_mcp_key", "grok_send_token_sha256")}
             | {"grok_cli": {"enabled": True, "target": "Botbridge"}}, "grok_cli_requires_routing"),
        ):
            write_cfg(bad)
            with self.assertRaisesRegex(ValueError, pattern):
                load_server_config(cfg_path)

        # Older routes DB without grok_cli columns/tables migrates cleanly.
        legacy_routes = self.directory / "legacy.routes"
        with closing(sqlite3.connect(legacy_routes)) as db, db:
            db.executescript("""
                CREATE TABLE route_binding (slot INTEGER PRIMARY KEY CHECK (slot = 1), name TEXT NOT NULL);
                CREATE TABLE route_requests (
                    id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL,
                    text TEXT NOT NULL, reply_to TEXT REFERENCES route_requests(id),
                    state TEXT NOT NULL DEFAULT 'queued', reply TEXT, kind TEXT, error TEXT,
                    grok_id TEXT UNIQUE, reply_token TEXT, dot_context TEXT, attempts INTEGER NOT NULL DEFAULT 0,
                    created REAL NOT NULL, next_attempt REAL NOT NULL, deadline REAL NOT NULL, delivered_at REAL
                );
            """)
            db.execute("""INSERT INTO route_requests (id,source,target,text,created,next_attempt,deadline)
                VALUES (?,'muse','dot','old row',1,1,9999999999)""", ("e" * 32,))
        migrated = Router(legacy_routes, self.ledger, lambda: None, now=self.now,
                          grok_cli_enabled=True, grok_cli_target=self.grok_target)
        self.assertEqual(migrated.result("muse", "e" * 32)["state"], "queued")
        self.assertEqual(migrated.grok_cli_queue_health()["queued"], 0)

    def test_p1_p2_target_isolation_crash_recovery_re_enable_followup_and_deadline_settlement(self):
        self.subscribe_dot()

        # 1. Crash/restart while sending NEVER resends; transitions sending -> uncertain -> reconcile.
        req_crash = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_crash, "to": "grok", "text": "崩溃不重发"}, role="muse")
        claimed = self.router.claim_grok_cli(target=self.grok_target)
        self.assertEqual(claimed["state"], "sending")
        with closing(self.router.connect()) as db:
            self.assertEqual(
                db.execute("SELECT state FROM grok_outbox WHERE id=?", (claimed["id"],)).fetchone()["state"],
                "sending",
            )
        # Simulate abrupt restart without grok_cli_delivery(): sending becomes uncertain immediately.
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True)
        self.timestamp += 120  # even past the 90s claim lease
        self.grok_reconcile_outcomes = [("found", "t_recovered", None)]
        sends_before = len(self.grok_sent)
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), sends_before)
        self.assertEqual(len(self.grok_reconcile_calls), 1)
        with closing(self.router.connect()) as db:
            row = db.execute("SELECT state FROM route_requests WHERE id=?", (req_crash,)).fetchone()
            box = db.execute("SELECT state, grok_message_id FROM grok_outbox WHERE id=?", (claimed["id"],)).fetchone()
        self.assertEqual((row["state"], box["state"], box["grok_message_id"]), ("delivered", "delivered", "t_recovered"))

        # In-process lease expiry on a stuck sending row also moves to uncertain without resending.
        req_lease = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_lease, "to": "grok", "text": "租约超期核对"}, role="muse")
        stuck = self.router.claim_grok_cli(target=self.grok_target)
        self.timestamp += 95
        self.grok_reconcile_outcomes = [("found", "t_lease", None)]
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), sends_before)
        with closing(self.router.connect()) as db:
            self.assertEqual(
                db.execute("SELECT state FROM route_requests WHERE id=?", (req_lease,)).fetchone()["state"],
                "delivered",
            )

        # 2. Target switch isolates in-flight outbound requests so Bot A's replies/notices NEVER leak to Bot B.
        self.subscribe_dot()
        g2d_bot_a = identifier()
        self.http("POST", "/v2/requests", {"request_id": g2d_bot_a, "to": "dot", "text": "BotA发Dot"}, role="grok")
        self.dot.dispatch()
        dot_ev_a = self.dot_sent[-1][3]["data"]

        g2m_bot_a = identifier()
        self.http("POST", "/v2/requests", {"request_id": g2m_bot_a, "to": "muse", "text": "BotA发Muse"}, role="grok")
        self.assertTrue(self.muse.dispatch())

        g2d_expiring_a = identifier()
        self.http("POST", "/v2/requests", {"request_id": g2d_expiring_a, "to": "dot", "text": "BotA过期通知"}, role="grok")

        bot_b = "99999999-8888-4777-8666-555555555555"
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True, grok_target=bot_b)
        # Startup clears stale probe state from the previous target.
        with closing(self.router.connect()) as db:
            st = db.execute("SELECT probe_connected, probe_bot_name, probe_at FROM grok_cli_status WHERE slot=1").fetchone()
        self.assertEqual((st["probe_connected"], st["probe_bot_name"], st["probe_at"]), (None, None, None))

        # Dot and Muse reply to Bot A's old requests after switching to Bot B -> NOT pushed to Bot B,
        # and still readable via GET/recover!
        self.mcp("tools/call", {"name": "submit_reply", "arguments": {
            "request_id": g2d_bot_a, "reply_token": dot_ev_a["reply_token"], "reply": "仅属BotA的Dot机密",
        }})
        self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "grok", "reply_to": g2m_bot_a, "text": "仅属BotA的Muse机密",
        }, role="muse")
        self.timestamp += self.router.delivery_seconds + 5
        self.router.maintenance()
        self.assertFalse(self.grok_cli.dispatch())
        status_d, rec_d = self.http("GET", f"/v2/requests/{g2d_bot_a}", role="grok")
        self.assertEqual((status_d, rec_d["state"], rec_d["reply"]), (200, "answered", "仅属BotA的Dot机密"))
        self.assertNotIn("delivery", rec_d)
        status_m, rec_m = self.http("GET", f"/v2/requests/{g2m_bot_a}", role="grok")
        self.assertEqual((status_m, rec_m["state"], rec_m["reply"]), (200, "answered", "仅属BotA的Muse机密"))

        # 3. Reply saved while CLI is disabled stays readable after CLI is re-enabled for the same bot.
        self.subscribe_dot()
        g2d_toggle = identifier()
        self.http("POST", "/v2/requests", {"request_id": g2d_toggle, "to": "dot", "text": "开关切换取回"}, role="grok")
        self.dot.dispatch()
        dot_ev_t = self.dot_sent[-1][3]["data"]

        self.open_bridge(muse_enabled=True, grok_cli_enabled=False)
        self.mcp("tools/call", {"name": "submit_reply", "arguments": {
            "request_id": g2d_toggle, "reply_token": dot_ev_t["reply_token"], "reply": "关闭期间保存的答复",
        }})
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True, grok_target=bot_b)
        status_t, rec_t = self.http("GET", f"/v2/requests/{g2d_toggle}", role="grok")
        self.assertEqual((status_t, rec_t["state"], rec_t["reply"]), (200, "answered", "关闭期间保存的答复"))

        # 4. In-flight send crossing deadline settles cleanly as delivered without violating monotonicity.
        req_edge = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_edge, "to": "grok", "text": "压线确认送达"}, role="muse")
        self.timestamp += self.router.delivery_seconds - 2
        edge_job = self.router.claim_grok_cli(target=bot_b)
        self.timestamp += 5  # now = deadline + 3, still inside 90s sending lease
        # Snapshot & maintenance must NOT prematurely expire while sending is still settling.
        self.router.maintenance()
        status_mid, mid_snap = self.http("GET", f"/v2/requests/{req_edge}", role="muse")
        self.assertEqual((status_mid, mid_snap["state"]), (200, "queued"))
        outcome_edge, err_edge = self.router.grok_cli_delivery(edge_job["id"], "accepted", message_id="t_edge")
        self.assertEqual((outcome_edge, err_edge), ("accepted", None))
        status_done, done_snap = self.http("GET", f"/v2/requests/{req_edge}", role="muse")
        self.assertEqual((status_done, done_snap["state"]), (200, "delivered"))
        # Grok can subsequently reply and Muse receives it normally.
        ans_status, _ = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "muse", "reply_to": req_edge, "text": "压线后正常回包",
        }, role="grok")
        self.assertEqual(ans_status, 200)

        # 5. Reconcile found after deadline matches snapshot terminal state (delivery_failed) and notifies Muse.
        req_late_rec = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_late_rec, "to": "grok", "text": "超窗核对命中"}, role="muse")
        late_job = self.router.claim_grok_cli(target=bot_b)
        self.router.grok_cli_delivery(late_job["id"], "unknown", error="send_timeout")
        self.timestamp += 10
        rec_job = self.router.claim_grok_cli_reconcile(target=bot_b)
        self.timestamp += self.router.delivery_seconds + 5
        # Caller observing past deadline sees delivery_failed/grok_delivery_unknown.
        status_obs, obs = self.http("GET", f"/v2/requests/{req_late_rec}", role="muse")
        self.assertEqual((status_obs, obs["state"], obs["error"]), (200, "delivery_failed", "grok_delivery_unknown"))
        rec_outcome, _ = self.router.grok_cli_reconcile(rec_job["id"], "found", message_id="t_late")
        self.assertEqual(rec_outcome, "failed")
        status_after, after = self.http("GET", f"/v2/requests/{req_late_rec}", role="muse")
        self.assertEqual((status_after, after["state"], after["error"]), (200, "delivery_failed", "grok_delivery_unknown"))
        while self.muse.dispatch():
            pass
        self.assertTrue(any("勿直接重发" in msg for _, msg in self.muse_sent))

        # 6. Hot fallback True -> False:
        #    (a) unattempted follow-up on a CLI-delivered parent dispatches cleanly via legacy Webhook;
        #    (b) in-flight sending item is NOT handed to Webhook (marked delivery_failed + notifies Muse);
        #    (c) expired unattempted item during downtime marks expired AND notifies Muse.
        parent_cli = identifier()
        self.http("POST", "/v2/requests", {"request_id": parent_cli, "to": "grok", "text": "CLI父请求"}, role="muse")
        self.assertTrue(self.grok_cli.dispatch())  # delivered via CLI (grok_id is NULL)

        followup_cli = identifier()
        self.http("POST", "/v2/requests", {
            "request_id": followup_cli, "to": "grok", "reply_to": parent_cli, "text": "热退化追问不卡死",
        }, role="muse")

        sending_downtime = identifier()
        self.http("POST", "/v2/requests", {
            "request_id": sending_downtime, "to": "grok", "text": "发送中热退化不重发",
        }, role="muse")
        # Claim sending_downtime specifically into state='sending' while leaving followup_cli at attempts=0.
        with closing(self.router.connect()) as db, db:
            db.execute("UPDATE grok_outbox SET state='sending', attempts=1 WHERE request_id=?", (sending_downtime,))
            db.execute("UPDATE route_requests SET attempts=1 WHERE id=?", (sending_downtime,))

        expired_downtime = identifier()
        self.http("POST", "/v2/requests", {
            "request_id": expired_downtime, "to": "grok", "text": "停机过期补通知",
        }, role="muse")
        # Make only expired_downtime past deadline while followup_cli is still fresh.
        with closing(self.router.connect()) as db, db:
            db.execute("UPDATE route_requests SET deadline=? WHERE id=?", (self.timestamp - 1, expired_downtime))
            db.execute("UPDATE grok_outbox SET deadline=? WHERE request_id=?", (self.timestamp - 1, expired_downtime))

        muse_before = len(self.muse_sent)
        self.open_bridge(muse_enabled=True, grok_cli_enabled=False)
        self.router.dispatch_grok()
        run = self.ledger.next_wake()
        self.assertIsNotNone(run)
        self.assertEqual(run["body"], "热退化追问不卡死")
        self.assertEqual(self.http("GET", f"/v2/requests/{sending_downtime}", role="muse")[1]["state"], "delivery_failed")

        status_exp, exp_snap = self.http("GET", f"/v2/requests/{expired_downtime}", role="muse")
        self.assertEqual((status_exp, exp_snap["state"]), (200, "expired"))
        while self.muse.dispatch():
            pass
        new_muse_msgs = [msg for _, msg in self.muse_sent[muse_before:]]
        self.assertTrue(any(expired_downtime in msg for msg in new_muse_msgs))
        self.assertTrue(any(sending_downtime in msg for msg in new_muse_msgs))

        # 7. Successful delivery refreshes probe_at while preserving cached bot_name;
        #    re-binding Muse session_id notifies Grok; route_worker survives unexpected exceptions.
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True, grok_target=bot_b)
        self.grok_cli.probe_status(force=True)
        self.timestamp += 50
        req_touch = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_touch, "to": "grok", "text": "刷新探针"}, role="muse")
        self.assertTrue(self.grok_cli.dispatch())
        with closing(self.router.connect()) as db:
            st = db.execute("SELECT probe_connected, probe_bot_name, probe_at FROM grok_cli_status WHERE slot=1").fetchone()
        self.assertEqual((st["probe_connected"], st["probe_bot_name"], st["probe_at"]), (1, "Botbridge", self.timestamp))

        g2m_rebind = identifier()
        self.http("POST", "/v2/requests", {"request_id": g2m_rebind, "to": "muse", "text": "换Muse侧聊通知Grok"}, role="grok")
        self.session_id = "22222222-3333-4444-8555-666666666666"
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True, grok_target=bot_b)
        self.assertTrue(self.grok_cli.dispatch())
        self.assertIn("session_id_changed", self.grok_sent[-1][1])

        calls = {"n": 0}

        def flaky_dispatch():
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("boom")
            self.bridge.stop.set()
            return False

        self.grok_cli.dispatch = flaky_dispatch
        with patch.object(self.bridge, "wait_worker", return_value=False):
            self.bridge.route_worker("grok_cli")
        self.assertEqual(calls["n"], 2)

    def test_probe_debounce_absorbs_single_transient_blip_but_reports_consecutive_or_hard_failures(self):
        from gb_muse.grok_cli_adapter import (
            PROBE_INTERVAL_SECONDS,
            PROBE_RECOVERY_INTERVAL_SECONDS,
            PROBE_RETRY_INTERVAL_SECONDS,
        )

        # 1. Startup failure before ever seeing online must surface immediately (no fake online).
        bot_id = self.grok_target
        responses = iter([
            {"connected": False, "bot_id": None, "bot_name": None, "error": "probe_timeout"},
            {"connected": True, "bot_id": bot_id, "bot_name": "Botbridge", "error": None},
            {"connected": False, "bot_id": None, "bot_name": None, "error": "probe_timeout"},
            {"connected": True, "bot_id": bot_id, "bot_name": "Botbridge", "error": None},
            {"connected": False, "bot_id": None, "bot_name": None, "error": "socket hang up"},
            {"connected": False, "bot_id": None, "bot_name": None, "error": "socket hang up"},
            {"connected": True, "bot_id": bot_id, "bot_name": "Botbridge", "error": None},
            {"connected": False, "bot_id": None, "bot_name": None, "error": "target_not_found"},
            {"connected": True, "bot_id": bot_id, "bot_name": "Botbridge", "error": None},
            {"connected": False, "bot_id": None, "bot_name": None, "error": "probe_timeout"},
            {"connected": False, "bot_id": None, "bot_name": None, "error": "probe_timeout"},
        ])
        adapter = GrokCliAdapter(
            self.router, bot_id,
            deliver=lambda _c, _t, _m: ("accepted", "m-live", None),
            probe=lambda _c, _t: next(responses),
            now=self.now,
        )

        # First probe fails at startup -> offline immediately + recovery interval.
        first = adapter.probe_status(force=True)
        self.assertEqual((first["connected"], first["error"]), (False, "probe_timeout"))
        self.assertEqual(adapter.next_probe_interval(), PROBE_RECOVERY_INTERVAL_SECONDS)

        # Next probe succeeds -> online + steady 90s interval.
        second = adapter.probe_status(force=True)
        self.assertEqual((second["connected"], second["bot_name"]), (True, "Botbridge"))
        self.assertEqual(adapter.next_probe_interval(), PROBE_INTERVAL_SECONDS)

        # Single transient failure -> absorbed (stays online with cached name) + 15s fast recheck.
        with self.assertLogs("gb_muse.grok_cli_adapter", level="INFO") as logs:
            blip = adapter.probe_status(force=True)
        self.assertEqual((blip["connected"], blip["bot_name"], blip["error"]), (True, "Botbridge", None))
        self.assertEqual(adapter.next_probe_interval(), PROBE_RETRY_INTERVAL_SECONDS)
        self.assertTrue(any("grok_cli_probe_transient_failure" in line for line in logs.output))

        # Recovery on recheck -> counter resets and interval returns to 90s.
        recovered = adapter.probe_status(force=True)
        self.assertTrue(recovered["connected"])
        self.assertEqual(adapter.next_probe_interval(), PROBE_INTERVAL_SECONDS)

        # Two consecutive transient failures -> first absorbed, second flips offline + 30s recovery interval.
        self.assertTrue(adapter.probe_status(force=True)["connected"])
        self.assertEqual(adapter.next_probe_interval(), PROBE_RETRY_INTERVAL_SECONDS)
        down = adapter.probe_status(force=True)
        self.assertEqual((down["connected"], down["error"]), (False, "socket hang up"))
        self.assertEqual(adapter.next_probe_interval(), PROBE_RECOVERY_INTERVAL_SECONDS)

        # Back online, then a hard configuration/auth failure -> flips offline immediately (no debounce).
        self.assertTrue(adapter.probe_status(force=True)["connected"])
        hard = adapter.probe_status(force=True)
        self.assertEqual((hard["connected"], hard["error"]), (False, "target_not_found"))
        self.assertEqual(adapter.next_probe_interval(), PROBE_RECOVERY_INTERVAL_SECONDS)

        # Successful live send resets transient failure count so one subsequent blip stays absorbed.
        self.assertTrue(adapter.probe_status(force=True)["connected"])
        self.assertTrue(adapter.probe_status(force=True)["connected"])  # transient count = 1
        self.assertEqual(adapter.next_probe_interval(), PROBE_RETRY_INTERVAL_SECONDS)
        adapter._touch_live_probe()
        self.assertEqual(adapter.next_probe_interval(), PROBE_INTERVAL_SECONDS)
        self.assertTrue(adapter.probe_status(force=True)["connected"])  # fresh transient count = 1 again

    def test_probe_cli_hard_codes_long_errors_single_flight_concurrency_and_90s_boundary(self):
        import threading
        from gb_muse.grok_cli_adapter import (
            PROBE_CACHE_SECONDS,
            PROBE_INTERVAL_SECONDS,
            PROBE_RECOVERY_INTERVAL_SECONDS,
            PROBE_RETRY_INTERVAL_SECONDS,
            _is_hard_probe_failure,
        )

        # 1. Real probe_cli() preserves structured OFFLINE_CODES and untruncated hard markers,
        #    keeps 4-key contract & redaction, and flips GrokCliAdapter offline immediately.
        state_file = self.directory / "probe-state.json"
        state_file.write_text(json.dumps({"calls": [], "responses": []}), encoding="utf-8")
        fake_gbot = make_fake_gbot(self.directory, state_file)
        long_prefix = "x" * 150
        state_file.write_text(json.dumps({
            "calls": [],
            "responses": [
                {"rc": 0, "stdout": json.dumps([{"id": self.grok_target, "name": "Botbridge", "kind": "bot"}])},
                {"rc": 1, "stdout": json.dumps({
                    "code": "EXPIRED_DESCRIPTOR", "error": "desktop gateway descriptor expired",
                })},
                {"rc": 0, "stdout": json.dumps([{"id": self.grok_target, "name": "Botbridge", "kind": "bot"}])},
                {"rc": 1, "stdout": json.dumps({
                    "error": f"{long_prefix} Bearer supersecret999999 failed 401 unauthorized",
                })},
                {"rc": 0, "stdout": json.dumps([{"id": self.grok_target, "name": "Botbridge", "kind": "bot"}])},
                {"rc": 1, "stderr": f"{long_prefix} Error: Cannot find module './dist/cli.js'"},
            ],
        }), encoding="utf-8")

        real_adapter = GrokCliAdapter(
            self.router, self.grok_target, command=fake_gbot, probe=probe_cli, now=self.now,
        )
        online = real_adapter.probe_status(force=True)
        self.assertEqual(set(online), {"connected", "bot_id", "bot_name", "error"})
        self.assertTrue(online["connected"])

        expired_desc = real_adapter.probe_status(force=True)
        self.assertEqual(expired_desc, {
            "connected": False, "bot_id": None, "bot_name": None, "error": "EXPIRED_DESCRIPTOR",
        })
        self.assertEqual(real_adapter.next_probe_interval(), PROBE_RECOVERY_INTERVAL_SECONDS)

        self.assertTrue(real_adapter.probe_status(force=True)["connected"])
        long_401 = real_adapter.probe_status(force=True)
        self.assertEqual(set(long_401), {"connected", "bot_id", "bot_name", "error"})
        self.assertFalse(long_401["connected"])
        self.assertLessEqual(len(long_401["error"]), 120)
        self.assertNotIn("supersecret999999", long_401["error"])
        self.assertTrue(_is_hard_probe_failure(long_401["error"]))
        self.assertEqual(real_adapter.next_probe_interval(), PROBE_RECOVERY_INTERVAL_SECONDS)

        self.assertTrue(real_adapter.probe_status(force=True)["connected"])
        missing_mod = real_adapter.probe_status(force=True)
        self.assertFalse(missing_mod["connected"])
        self.assertLessEqual(len(missing_mod["error"]), 120)
        self.assertTrue(_is_hard_probe_failure(missing_mod["error"]))

        # 2. Slow probe releases _probe_lock: concurrent probe_status(force=False/True) and
        #    _touch_live_probe() never block or double-spawn, and stale failure never overwrites
        #    a newer _touch_live_probe().
        probe_entered = threading.Event()
        release_probe = threading.Event()
        probe_calls = {"count": 0}

        def slow_probe(_cmd, _tgt):
            probe_calls["count"] += 1
            if probe_calls["count"] == 1:
                return {"connected": True, "bot_id": self.grok_target, "bot_name": "Botbridge", "error": None}
            if probe_calls["count"] == 2:
                probe_entered.set()
                self.assertTrue(release_probe.wait(5))
                return {"connected": False, "bot_id": None, "bot_name": None, "error": "EXPIRED_DESCRIPTOR"}
            if probe_calls["count"] == 3:
                raise RuntimeError("unexpected_probe_crash")
            return {"connected": True, "bot_id": self.grok_target, "bot_name": "Botbridge", "error": None}

        conc_adapter = GrokCliAdapter(self.router, self.grok_target, probe=slow_probe, now=self.now)
        self.assertTrue(conc_adapter.probe_status(force=True)["connected"])

        self.timestamp += PROBE_CACHE_SECONDS + 10
        slow_result = {}

        def run_slow():
            slow_result["value"] = conc_adapter.probe_status(force=True)

        worker = threading.Thread(target=run_slow, daemon=True)
        worker.start()
        self.assertTrue(probe_entered.wait(2))

        # Both force=False and force=True return cached state immediately without spawning a 2nd probe.
        cached_non_force = conc_adapter.probe_status(force=False)
        cached_force = conc_adapter.probe_status(force=True)
        self.assertTrue(cached_non_force["connected"])
        self.assertTrue(cached_force["connected"])
        self.assertEqual(probe_calls["count"], 2)

        # Live delivery finishes while slow probe is in flight -> completes immediately & bumps generation.
        self.timestamp += 5
        touch_at = self.timestamp
        conc_adapter._touch_live_probe()

        release_probe.set()
        worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertTrue(slow_result["value"]["connected"])
        self.assertEqual(conc_adapter.next_probe_interval(), PROBE_INTERVAL_SECONDS)
        with closing(self.router.connect()) as db:
            st = db.execute("SELECT probe_connected, probe_at FROM grok_cli_status WHERE slot=1").fetchone()
        self.assertEqual((st["probe_connected"], st["probe_at"]), (1, touch_at))

        # Exception inside probe clears _probe_in_flight so subsequent probes still run.
        with self.assertRaises(RuntimeError):
            conc_adapter.probe_status(force=True)
        self.assertTrue(conc_adapter.probe_status(force=True)["connected"])
        self.assertEqual(probe_calls["count"], 4)

        # 3. 90s boundary does NOT trigger double probe or pierce the 15s debounce window.
        self.assertGreater(PROBE_CACHE_SECONDS, PROBE_INTERVAL_SECONDS)
        boundary_calls = {"count": 0}
        boundary_responses = iter([
            {"connected": True, "bot_id": self.grok_target, "bot_name": "Botbridge", "error": None},
            {"connected": False, "bot_id": None, "bot_name": None, "error": "probe_timeout"},
        ])

        def counted_probe(_cmd, _tgt):
            boundary_calls["count"] += 1
            return next(boundary_responses)

        boundary_adapter = GrokCliAdapter(self.router, self.grok_target, probe=counted_probe, now=self.now)
        self.assertTrue(boundary_adapter.probe_status(force=True)["connected"])
        self.assertEqual(boundary_calls["count"], 1)

        # At t = 90s, /v2/health (force=False) uses 120s cache instead of triggering an extra probe.
        self.timestamp += PROBE_INTERVAL_SECONDS
        self.assertTrue(boundary_adapter.probe_status(force=False)["connected"])
        self.assertEqual(boundary_calls["count"], 1)

        # route_worker's scheduled force=True probe gets a single transient blip -> absorbed + 15s retry.
        self.assertTrue(boundary_adapter.probe_status(force=True)["connected"])
        self.assertEqual(boundary_calls["count"], 2)
        self.assertEqual(boundary_adapter.next_probe_interval(), PROBE_RETRY_INTERVAL_SECONDS)

        # Follow-up /v2/health calls during the 15s retry window stay cached and never pierce debounce.
        self.timestamp += 5
        self.assertTrue(boundary_adapter.probe_status(force=False)["connected"])
        self.assertEqual(boundary_calls["count"], 2)

    def test_dispatch_truncation_probe_if_due_offline_cooldown_and_reconcile_touch_probe(self):
        # 1. dispatch_one uses _bound_job_message so oversized payload keeps header and tail intact.
        long_req = identifier()
        status_long, _ = self.http("POST", "/v2/requests", {
            "request_id": long_req, "to": "grok", "text": "占位正文",
        }, role="muse")
        self.assertEqual(status_long, 200)
        with closing(self.router.connect()) as db, db:
            db.execute("UPDATE grok_outbox SET text=? WHERE request_id=?", ("长" * 30_000, long_req))
        self.assertTrue(self.grok_cli.dispatch())
        sent_text = self.grok_sent[-1][1]
        self.assertLessEqual(len(sent_text.encode("utf-8")), MAX_MESSAGE_BYTES)
        self.assertTrue(sent_text.startswith(f"[来源：Muse] [新委托] [request_id：{long_req}]"))
        self.assertIn("正文过长已截断", sent_text)
        self.assertIn(f"--to muse --reply-to {long_req}", sent_text)

        # 2. probe_if_due skips redundant probes after _touch_live_probe() within PROBE_INTERVAL_SECONDS,
        #    and probes normally when due, offline, or debouncing a transient failure.
        probe_state_file = self.directory / "probe-if-due-state.json"
        probe_state_file.write_text(json.dumps({
            "calls": [],
            "responses": [
                {"rc": 0, "stdout": json.dumps([{"id": self.grok_target, "name": "Botbridge", "kind": "bot"}])},
                {"rc": 0, "stdout": json.dumps([{"id": self.grok_target, "name": "Botbridge", "kind": "bot"}])},
                {"rc": 1, "stderr": "socket hang up"},
                {"rc": 1, "stderr": "socket hang up"},
                {"rc": 0, "stdout": json.dumps([{"id": self.grok_target, "name": "Botbridge", "kind": "bot"}])},
            ],
        }), encoding="utf-8")
        fake_gbot = make_fake_gbot(self.directory, probe_state_file)
        due_adapter = GrokCliAdapter(
            self.router, self.grok_target, command=fake_gbot, probe=probe_cli, now=self.now,
        )

        self.assertTrue(due_adapter.probe_if_due()["connected"])
        self.assertEqual(len(json.loads(probe_state_file.read_text(encoding="utf-8"))["calls"]), 1)

        self.timestamp += 20
        due_adapter._touch_live_probe()
        self.timestamp += PROBE_INTERVAL_SECONDS - 1
        self.assertTrue(due_adapter.probe_if_due()["connected"])
        self.assertEqual(len(json.loads(probe_state_file.read_text(encoding="utf-8"))["calls"]), 1)

        self.timestamp += 1
        self.assertTrue(due_adapter.probe_if_due()["connected"])
        self.assertEqual(len(json.loads(probe_state_file.read_text(encoding="utf-8"))["calls"]), 2)

        # Transient failure keeps cached connected=True, but _consecutive_probe_failures != 0 forces probe.
        self.timestamp += PROBE_INTERVAL_SECONDS
        self.assertTrue(due_adapter.probe_if_due()["connected"])  # transient blip #1
        self.assertEqual(len(json.loads(probe_state_file.read_text(encoding="utf-8"))["calls"]), 3)
        self.assertFalse(due_adapter.probe_if_due()["connected"])  # transient blip #2 -> offline
        self.assertEqual(len(json.loads(probe_state_file.read_text(encoding="utf-8"))["calls"]), 4)
        # Offline cache never skips probe_if_due.
        self.assertTrue(due_adapter.probe_if_due()["connected"])
        self.assertEqual(len(json.loads(probe_state_file.read_text(encoding="utf-8"))["calls"]), 5)

        # 3. Offline cooldown prevents hammering gbot send across queued backlog,
        #    and resumes immediately when cooldown expires or probe recovers online.
        backlog_ids = [identifier(), identifier(), identifier()]
        for rid in backlog_ids:
            self.http("POST", "/v2/requests", {"request_id": rid, "to": "grok", "text": f"积压-{rid}"}, role="muse")
        sent_before = len(self.grok_sent)
        self.grok_outcomes = [
            ("offline", None, "EXPIRED_DESCRIPTOR"),
            ("offline", None, "EXPIRED_DESCRIPTOR"),
            ("accepted", "t_ok1", None),
            ("accepted", "t_ok2", None),
            ("accepted", "t_ok3", None),
        ]

        # 1st attempt hits offline -> 2s cooldown.
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), sent_before + 1)
        self.timestamp += 1
        self.assertFalse(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), sent_before + 1)

        # Cooldown expires at +2s -> 2nd attempt hits offline -> 4s cooldown.
        self.timestamp += 1
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), sent_before + 2)
        self.timestamp += 3
        self.assertFalse(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), sent_before + 2)

        # Probe comes back online -> immediately clears cooldown so dispatch succeeds without waiting.
        self.grok_connected = True
        self.assertTrue(self.grok_cli.probe_status(force=True)["connected"])
        self.assertEqual((self.grok_cli._offline_streak, self.grok_cli._offline_until), (0, 0.0))
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), sent_before + 3)
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), sent_before + 4)
        self.timestamp += 1  # job1's own SQLite next_attempt reaches +6s
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), sent_before + 5)

        # 4. reconcile_one passes after_id when using reconcile_via_cli and refreshes _touch_live_probe on accepted.
        rec_state_file = self.directory / "reconcile-one-state.json"
        rec_req = identifier()
        rec_header = header_line({"kind": "request", "source": "muse", "request_id": rec_req})
        rec_state_file.write_text(json.dumps({
            "calls": [],
            "responses": [
                {"rc": 0, "stdout": json.dumps({
                    "target": {"id": self.grok_target, "name": "Botbridge"},
                    "transcript": {"entries": [
                        {"kind": "message", "role": "user", "id": "t_rec_99", "content": rec_header + "\n增量核对"},
                    ]},
                })},
            ],
        }), encoding="utf-8")
        rec_gbot = make_fake_gbot(self.directory, rec_state_file)
        self.http("POST", "/v2/requests", {"request_id": rec_req, "to": "grok", "text": "核对刷新探针"}, role="muse")
        uncertain_job = self.router.claim_grok_cli(target=self.grok_target)
        self.router.grok_cli_delivery(uncertain_job["id"], "unknown", error="send_timeout")
        self.timestamp += 5

        rec_adapter = GrokCliAdapter(
            self.router, self.grok_target, command=rec_gbot,
            reconcile=reconcile_via_cli, probe=self.probe_grok, now=self.now,
        )
        # Seed offline cooldown & stale probe to verify reconcile_one clears cooldown and touches live probe.
        rec_adapter._offline_streak = 2
        rec_adapter._offline_until = self.timestamp + 10
        with patch.object(self.router, "last_grok_cli_message_id", create=True, return_value="t50u") as cursor_mock:
            self.assertTrue(rec_adapter.reconcile_one())
        cursor_mock.assert_called_once_with(self.grok_target)
        rec_calls = json.loads(rec_state_file.read_text(encoding="utf-8"))["calls"]
        self.assertEqual(len(rec_calls), 1)
        self.assertIn("--after", rec_calls[0]["argv"])
        self.assertIn("t50u", rec_calls[0]["argv"])
        self.assertEqual((rec_adapter._offline_streak, rec_adapter._offline_until), (0, 0.0))
        with closing(self.router.connect()) as db:
            st = db.execute("SELECT probe_connected, probe_at FROM grok_cli_status WHERE slot=1").fetchone()
        self.assertEqual((st["probe_connected"], st["probe_at"]), (1, self.timestamp))


if __name__ == "__main__":
    unittest.main()
