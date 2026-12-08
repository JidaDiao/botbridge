import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from gb_muse.dot_adapter import DotAdapter
from gb_muse.ledger import Ledger, Rejected
from gb_muse.muse_adapter import (
    MAX_REQUEST_LINE, MuseAdapter, _bound_job_message, _bound_message, format_message, probe_socket, send_via_socket,
)
from gb_muse.router import Router
from gb_muse.server import Bridge, load as load_server_config, make_server
try:
    from test_routed_integration import MemoryServer
except ImportError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_routed_integration import MemoryServer


def identifier():
    return secrets.token_hex(16)


class FakeMuseSocket:
    def __init__(self, path, handler):
        self.path = Path(path)
        self.handler = handler
        self.requests = []
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self._thread.start()
        assert self._ready.wait(2)
        return self

    def __exit__(self, *_exc):
        self._stop.set()
        self._thread.join(timeout=2)

    def _serve(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(str(self.path))
            srv.listen(8)
            srv.settimeout(0.1)
            self._ready.set()
            while not self._stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                with conn:
                    raw = conn.makefile("rb").readline()
                    if not raw:
                        continue
                    payload = json.loads(raw.decode("utf-8"))
                    self.requests.append(payload)
                    reply = self.handler(payload)
                    conn.sendall((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))


class MuseAdapterSocketTests(unittest.TestCase):
    session_id = "11111111-2222-4333-8444-555555555555"

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.sock = self.root / "musegadget.sock"

    def test_socket_probe_and_send_classifications(self):
        self.assertEqual(probe_socket(self.sock),
                         {"connected": False, "muse_name": None, "error": "FileNotFoundError"})
        self.assertEqual(send_via_socket(self.sock, self.session_id, "hello"),
                         ("offline", None, "FileNotFoundError"))

        responses = [
            {"ok": True, "muse_name": "测试Muse"},
            {"ok": True, "status": 200, "response": {"is_thread": True, "message_id": "msg-1",
                                                     "session_id": self.session_id}},
            {"ok": True, "status": 200, "response": {"session_id": "other-session"}},
            {"ok": False, "error": "not connected to the Muse"},
            {"ok": False, "status": 503, "response": "unavailable"},
            {"ok": False, "status": 400, "response": "bad request"},
            {"ok": False, "error": "session_id must be letters, digits and dashes"},
            {"ok": False, "error": "not connected to the Muse"},
        ]

        with FakeMuseSocket(self.sock, lambda _req: responses.pop(0)) as fake:
            self.assertEqual(probe_socket(self.sock), {"connected": True, "muse_name": "测试Muse", "error": None})
            self.assertEqual(send_via_socket(self.sock, self.session_id, "hi"), ("accepted", "msg-1", None))
            self.assertEqual(send_via_socket(self.sock, self.session_id, "hi"), ("failed", None, "session_id_mismatch"))
            self.assertEqual(send_via_socket(self.sock, self.session_id, "hi"), ("offline", None, "not_connected"))
            self.assertEqual(send_via_socket(self.sock, self.session_id, "hi"), ("retry", None, "http_503"))
            self.assertEqual(send_via_socket(self.sock, self.session_id, "hi"), ("failed", None, "http_400"))
            self.assertEqual(send_via_socket(self.sock, self.session_id, "hi"),
                             ("failed", None, "session_id must be letters, digits and dashes"))
            self.assertEqual(probe_socket(self.sock),
                             {"connected": False, "muse_name": None, "error": "not connected to the Muse"})
            self.assertEqual(fake.requests[0], {"op": "muse_name"})
            self.assertEqual(fake.requests[1], {"session_id": self.session_id, "message": "hi"})

    def test_format_message_includes_source_request_id_and_reply_hint(self):
        req_id = "a" * 32
        parent_id = "b" * 32
        inbound = format_message({
            "kind": "request", "source": "grok", "request_id": req_id,
            "reply_to": parent_id, "text": "请确认发版时间",
        })
        self.assertIn("[来源：Grok Bot]", inbound)
        self.assertIn(req_id, inbound)
        self.assertIn(parent_id, inbound)
        self.assertIn(f"--to grok --reply-to {req_id}", inbound)

        question = format_message({
            "kind": "reply", "source": "dot", "request_id": req_id,
            "reply_kind": "question", "text": "预算上限是多少？",
        })
        self.assertIn("[来源：Dot]", question)
        self.assertIn("[反问]", question)
        self.assertIn(f"--to dot --reply-to {req_id}", question)

        late = format_message({
            "kind": "reply", "source": "grok", "request_id": req_id,
            "reply_kind": "late_answer", "text": "迟到的结论",
        })
        self.assertIn("[晚到答复]", late)

        # Dense escaped payload exceeding 63 KiB is safely bounded below asyncio's 64 KiB line cap.
        oversized = '"' * (40 * 1024)
        bounded = _bound_message(self.session_id, oversized)
        raw = (json.dumps(bounded, ensure_ascii=False) + "\n").encode("utf-8")
        self.assertLessEqual(len(raw), MAX_REQUEST_LINE)
        self.assertIn("正文过长已截断", bounded["message"])

    def test_bound_job_message_truncates_body_only_preserving_header_and_suffix(self):
        req_id = "c" * 32
        parent_id = "d" * 32
        oversized_body = '"' * (40 * 1024)

        req_job = {
            "kind": "request",
            "source": "grok",
            "request_id": req_id,
            "reply_to": parent_id,
            "text": oversized_body,
        }
        bounded_req = _bound_job_message(self.session_id, req_job)
        req_raw = (json.dumps({"session_id": self.session_id, "message": bounded_req}, ensure_ascii=False) + "\n").encode("utf-8")
        self.assertLessEqual(len(req_raw), MAX_REQUEST_LINE)
        self.assertTrue(bounded_req.startswith(f"[来源：Grok Bot] [新委托] [request_id：{req_id}]\n[关联原请求：{parent_id}]\n"))
        self.assertIn("正文过长已截断", bounded_req)
        self.assertTrue(bounded_req.endswith(
            f"\n\n[回传说明：完成后请通过 Botbridge 客户端回复，携带 --to grok --reply-to {req_id}]"
        ))

        question_job = {
            "kind": "reply",
            "source": "dot",
            "request_id": req_id,
            "reply_kind": "question",
            "text": oversized_body,
        }
        bounded_question = _bound_job_message(self.session_id, question_job)
        q_raw = (json.dumps({"session_id": self.session_id, "message": bounded_question}, ensure_ascii=False) + "\n").encode("utf-8")
        self.assertLessEqual(len(q_raw), MAX_REQUEST_LINE)
        self.assertTrue(bounded_question.startswith(f"[来源：Dot] [反问] [request_id：{req_id}]\n"))
        self.assertIn("正文过长已截断", bounded_question)
        self.assertTrue(bounded_question.endswith(
            f"\n\n[补充说明：如需继续补充或追问，可携带 --to dot --reply-to {req_id}]"
        ))

        # Extreme fallback when header+suffix alone exceed MAX_REQUEST_LINE.
        huge_req_job = {
            "kind": "request",
            "source": "grok",
            "request_id": "x" * (MAX_REQUEST_LINE + 100),
            "text": "body",
        }
        fallback = _bound_job_message(self.session_id, huge_req_job)
        fallback_raw = (json.dumps({"session_id": self.session_id, "message": fallback}, ensure_ascii=False) + "\n").encode("utf-8")
        self.assertLessEqual(len(fallback_raw), MAX_REQUEST_LINE)
        self.assertIn("正文过长已截断", fallback)

    def test_non_blocking_probe_releases_lock_and_preserves_live_send(self):
        clock = [100.0]
        probe_started = threading.Event()
        release_probe = threading.Event()
        probe_calls = []
        next_probe_result = [{"connected": True, "muse_name": "测试Muse", "error": None}]

        def blocking_probe(_socket_path):
            idx = len(probe_calls)
            probe_calls.append(idx)
            if idx >= 1:
                probe_started.set()
                assert release_probe.wait(timeout=2)
            return dict(next_probe_result[0])

        adapter = MuseAdapter(router=None, session_id=self.session_id, probe=blocking_probe, now=lambda: clock[0])

        # Cold probe without cache: concurrent probe_status() returns probe_pending immediately.
        probe_calls.clear()
        cold_probe_started = threading.Event()
        cold_release = threading.Event()

        def cold_blocking_probe(_socket_path):
            probe_calls.append(len(probe_calls))
            cold_probe_started.set()
            assert cold_release.wait(timeout=2)
            return {"connected": True, "muse_name": "测试Muse", "error": None}

        cold_adapter = MuseAdapter(router=None, session_id=self.session_id, probe=cold_blocking_probe, now=lambda: clock[0])
        cold_holder = []
        cold_thread = threading.Thread(target=lambda: cold_holder.append(cold_adapter.probe_status()))
        cold_thread.start()
        self.assertTrue(cold_probe_started.wait(timeout=2))
        self.assertEqual(
            cold_adapter.probe_status(),
            {"connected": False, "muse_name": None, "error": "probe_pending"},
        )
        cold_release.set()
        cold_thread.join(timeout=2)
        self.assertEqual(cold_holder, [{"connected": True, "muse_name": "测试Muse", "error": None}])

        # Seed online cache, then launch a slow failing probe and touch live send mid-flight.
        probe_calls.clear()
        self.assertEqual(adapter.probe_status(), {"connected": True, "muse_name": "测试Muse", "error": None})
        clock[0] += 10.0
        next_probe_result[0] = {"connected": False, "muse_name": None, "error": "timed_out"}

        holder = []
        probe_thread = threading.Thread(target=lambda: holder.append(adapter.probe_status(force=True)))
        probe_thread.start()
        self.assertTrue(probe_started.wait(timeout=2))

        # Concurrent probe_status returns stale cache immediately without waiting or spawning a 2nd probe.
        self.assertEqual(
            adapter.probe_status(force=True),
            {"connected": True, "muse_name": "测试Muse", "error": None},
        )
        self.assertEqual(len(probe_calls), 2)

        # Live send succeeds while slow probe is in flight; stale probe failure must not overwrite it.
        clock[0] += 1.0
        adapter._touch_live_probe()
        release_probe.set()
        probe_thread.join(timeout=2)

        self.assertEqual(holder, [{"connected": True, "muse_name": "测试Muse", "error": None}])
        self.assertEqual(
            adapter.probe_status(),
            {"connected": True, "muse_name": "测试Muse", "error": None},
        )


class SixWayMuseGadgetIntegrationTests(unittest.TestCase):
    muse_token = "m" * 48
    grok_token = "g" * 48
    mcp_key = "d" * 48
    session_id = "11111111-2222-4333-8444-555555555555"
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
        self.owner = identifier()
        self.configuration = {
            "chat": "muse-side-chat",
            "bot": "grok-bot",
            "public_base": "https://bridge.example.com",
            "webhook_url": "https://grok.example.com/wake",
            "webhook_key": "fixture-webhook-key",
            "muse_token_sha256": hashlib.sha256(self.muse_token.encode()).hexdigest(),
            "grok_send_token_sha256": hashlib.sha256(self.grok_token.encode()).hexdigest(),
            "dot_mcp_key": self.mcp_key,
            "muse_gadget": {"enabled": True, "session_id": self.session_id},
        }
        self.open_bridge(muse_enabled=True)

    def now(self):
        return self.timestamp

    def open_bridge(self, *, muse_enabled=True, session_id=None):
        active_session = session_id or self.session_id
        self.ledger = Ledger(self.directory / "legacy.sqlite3", self.configuration["chat"],
                             self.configuration["bot"], now=self.now)
        self.ledger.recover()
        self.bridge = Bridge(self.configuration, self.ledger)
        self.router = Router(self.directory / "routes.sqlite3", self.ledger, self.bridge.notify,
                             now=self.now, wait_slots=self.bridge.routed_waiters,
                             muse_enabled=muse_enabled,
                             muse_session_id=active_session if muse_enabled else None)
        self.dot = DotAdapter(self.router, self.directory / "dot.sqlite3", self.mcp_key,
                              deliver=self.deliver_dot, now=self.now)
        self.muse = MuseAdapter(self.router, active_session, deliver=self.deliver_muse,
                                probe=self.probe_muse, now=self.now) if muse_enabled else None
        self.bridge.router = self.router
        self.bridge.dot = self.dot
        self.bridge.muse = self.muse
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

    def wake_grok(self):
        self.router.dispatch_grok()
        run = self.ledger.next_wake()
        self.assertIsNotNone(run)
        with patch("gb_muse.server.post", return_value={"runUuid": "test-run"}):
            self.bridge.dispatch(run)
        return run["id"], run["secret"]

    def grok_helper(self, route, run, payload):
        wake, token = run
        status, response = self.http("POST", "/v1/grok/" + route, {
            "wake": wake, "owner": self.owner, **payload,
        }, headers={"Authorization": "Bearer " + token})
        self.assertEqual(status, 200, response)
        return response

    def test_grok_and_dot_can_delegate_to_muse_and_receive_reply_with_direction_guard(self):
        tools = {t["name"]: t for t in self.mcp("tools/list")["result"]["tools"]}
        self.assertEqual(tools["send_request"]["inputSchema"]["properties"]["to"], {"enum": ["grok", "muse"]})

        # 1. Grok -> Muse
        grok_req = identifier()
        status, created = self.http("POST", "/v2/requests",
                                    {"request_id": grok_req, "to": "muse", "text": "Grok 请 Muse 核对排期"},
                                    role="grok")
        self.assertEqual((status, created["state"]), (200, "queued"))

        # Cannot answer before delivery was attempted.
        status, err = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "grok", "reply_to": grok_req, "text": "过早回复",
        }, role="muse")
        self.assertEqual((status, err["error"]), (409, "request_not_delivered"))

        self.assertTrue(self.muse.dispatch())
        self.assertEqual(self.muse_sent[-1][0], self.session_id)
        self.assertIn("[来源：Grok Bot]", self.muse_sent[-1][1])
        self.assertIn(f"--to grok --reply-to {grok_req}", self.muse_sent[-1][1])
        status, pending = self.http("GET", f"/v2/requests/{grok_req}", role="grok")
        self.assertEqual((status, pending["state"]), (200, "delivered"))

        # Wrong --to direction must be rejected to prevent misrouting.
        status, err = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "dot", "reply_to": grok_req, "text": "错发给 Dot",
        }, role="muse")
        self.assertEqual((status, err["error"]), (409, "reply_target_mismatch"))

        # Correct reply saves and is idempotent on retry.
        muse_reply_id = identifier()
        reply_payload = {"request_id": muse_reply_id, "to": "grok", "reply_to": grok_req, "text": "排期已确认"}
        status, saved = self.http("POST", "/v2/requests", reply_payload, role="muse")
        self.assertEqual((status, saved["state"], saved["duplicate"]), (200, "reply_saved", False))
        status, dup = self.http("POST", "/v2/requests", reply_payload, role="muse")
        self.assertEqual((status, dup["state"], dup["duplicate"]), (200, "reply_saved", True))
        status, conflict = self.http("POST", "/v2/requests",
                                     {**reply_payload, "request_id": identifier(), "text": "改口"}, role="muse")
        self.assertEqual((status, conflict["error"]), (409, "reply_already_saved"))

        status, grok_res = self.http("GET", f"/v2/requests/{grok_req}", role="grok")
        self.assertEqual((status, grok_res["state"], grok_res["reply"]), (200, "answered", "排期已确认"))

        # 2. Dot -> Muse
        dot_req = identifier()
        tool = self.mcp("tools/call", {"name": "send_request", "arguments": {
            "to": "muse", "request_id": dot_req, "text": "Dot 请 Muse 补充背景",
        }})["result"]
        self.assertFalse(tool["isError"])
        self.assertTrue(self.muse.dispatch())
        self.assertIn("[来源：Dot]", self.muse_sent[-1][1])
        self.assertIn(f"--to dot --reply-to {dot_req}", self.muse_sent[-1][1])

        status, err = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "grok", "reply_to": dot_req, "text": "错发给 Grok",
        }, role="muse")
        self.assertEqual((status, err["error"]), (409, "reply_target_mismatch"))

        status, saved = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "dot", "reply_to": dot_req, "text": "背景已补充",
        }, role="muse")
        self.assertEqual((status, saved["state"]), (200, "reply_saved"))
        dot_res = self.mcp("tools/call", {"name": "get_result",
                                          "arguments": {"request_id": dot_req}})["result"]["structuredContent"]
        self.assertEqual((dot_res["state"], dot_res["reply"]), ("answered", "背景已补充"))

    def test_muse_to_grok_sdk_async_push_followup_and_late_result(self):
        # Submit returns async intake immediately.
        first = identifier()
        status, intake = self.http("POST", "/v2/requests",
                                   {"request_id": first, "to": "grok", "text": "请检查方案一"},
                                   role="muse")
        self.assertEqual((status, intake["state"], intake["delivery"]), (200, "queued", "muse_gadget"))

        run = self.wake_grok()
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        legacy_first = pulled["messages"][0]["request_id"]
        self.grok_helper("answer", run, {"request_id": legacy_first, "result_id": identifier(),
                                         "kind": "question", "text": "请补充预算范围"})

        # Synced automatically on answer; GET never leaks reply body in SDK mode.
        status, polled = self.http("GET", f"/v2/requests/{first}?wait=4", role="muse")
        self.assertEqual((status, polled["delivery"], polled["muse_delivery"]), (200, "muse_gadget", "queued"))
        self.assertNotIn("reply", polled)
        # Legacy ledger not acknowledged until Muse SDK returns ok: true.
        with self.ledger.transaction(write=False) as db:
            self.assertIsNone(self.ledger.request(db, legacy_first)["delivered"])

        self.assertTrue(self.muse.dispatch())
        self.assertIn("[来源：Grok Bot] [反问]", self.muse_sent[-1][1])
        self.assertIn("请补充预算范围", self.muse_sent[-1][1])
        with self.ledger.transaction(write=False) as db:
            legacy_row = self.ledger.request(db, legacy_first)
        self.assertIsNotNone(legacy_row["delivered"])
        self.assertEqual(legacy_row["delivered_kind"], "muse_gadget")

        # Same-direction follow-up from Muse to Grok works even after parent became answered.
        followup = identifier()
        status, follow_intake = self.http("POST", "/v2/requests", {
            "request_id": followup, "to": "grok", "reply_to": first, "text": "预算上限 5000",
        }, role="muse")
        self.assertEqual((status, follow_intake["state"], follow_intake["delivery"]),
                         (200, "queued", "muse_gadget"))
        self.router.dispatch_grok()
        pulled2 = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        legacy_followup = pulled2["messages"][0]["request_id"]
        self.assertEqual(pulled2["messages"][0]["reply_to"], legacy_first)

        # Delivered async request waits quietly with no timeout nag; reply hours later delivers normally.
        self.timestamp += 3 * 3600
        self.router.maintenance()
        self.assertEqual(self.router.sync_grok_muse_replies(), 0)
        self.assertFalse(self.muse.dispatch())

        self.grok_helper("answer", run, {"request_id": legacy_followup, "result_id": identifier(),
                                         "kind": "answer", "text": "三小时后的最终核算结果"})
        self.assertTrue(self.muse.dispatch())
        self.assertIn("[来源：Grok Bot] [答复]", self.muse_sent[-1][1])
        self.assertIn("三小时后的最终核算结果", self.muse_sent[-1][1])

    def test_muse_to_dot_sdk_async_push_quiet_wait_and_undelivered_failure_notice(self):
        self.subscribe_dot()
        req = identifier()
        status, intake = self.http("POST", "/v2/requests",
                                   {"request_id": req, "to": "dot", "text": "请 Dot 汇总要点"},
                                   role="muse")
        self.assertEqual((status, intake["delivery"]), (200, "muse_gadget"))
        self.dot.dispatch()
        event = self.dot_sent[-1][3]["data"]

        # Delivered async request does not expire or send timeout nags even hours later.
        self.timestamp += 2 * 3600
        self.router.maintenance()
        self.assertFalse(self.muse.dispatch())
        status, still_open = self.http("GET", f"/v2/requests/{req}", role="muse")
        self.assertEqual((status, still_open["state"]), (200, "delivered"))

        reply_tool = self.mcp("tools/call", {"name": "submit_reply", "arguments": {
            "request_id": req, "reply_token": event["reply_token"], "reply": "Dot 两小时后总结",
        }})["result"]
        self.assertFalse(reply_tool["isError"], reply_tool)
        self.assertTrue(self.muse.dispatch())
        self.assertIn("[来源：Dot] [答复]", self.muse_sent[-1][1])
        self.assertIn("Dot 两小时后总结", self.muse_sent[-1][1])

        # Undelivered Dot request that misses delivery window DOES emit a delivery timeout notice.
        undelivered = identifier()
        self.http("POST", "/v2/requests",
                  {"request_id": undelivered, "to": "dot", "text": "Dot 离线未送达"},
                  role="muse")
        self.timestamp += self.router.delivery_seconds + 5
        self.router.maintenance()
        self.assertTrue(self.muse.dispatch())
        self.assertIn("[来源：Dot] [投递超时]", self.muse_sent[-1][1])

    def test_retry_backoff_health_and_strict_mutual_exclusion_with_degraded_mode(self):
        # SDK mode ON blocks legacy v1 submit (mutual exclusion).
        status, blocked = self.http("POST", "/v1/muse/submit", {
            "chat": self.configuration["chat"], "request_id": identifier(), "text": "旧通道提交",
        }, role="muse")
        self.assertEqual((status, blocked["error"]), (409, "muse_gadget_mode_active"))

        # Offline + transient retry leaves item queued and surfaces health + last_error.
        req = identifier()
        self.http("POST", "/v2/requests", {"request_id": req, "to": "muse", "text": "重试测试"}, role="grok")
        self.muse_connected = False
        self.muse_outcomes = [("offline", None, "not_connected"), ("retry", None, "http_503")]
        self.assertTrue(self.muse.dispatch())
        status, health = self.http("GET", "/v2/health", role="muse")
        self.assertEqual(status, 200)
        self.assertTrue(health["muse_gadget"]["enabled"])
        self.assertFalse(health["muse_gadget"]["connected"])
        self.assertEqual(health["muse_gadget"]["queued"], 1)
        self.assertEqual(health["muse_gadget"]["last_error"], "not_connected")
        self.assertEqual(health["queues"]["muse"]["queued"], 1)
        self.assertNotIn(self.session_id, json.dumps(health))

        self.timestamp += 5
        self.assertTrue(self.muse.dispatch())
        self.timestamp += 5
        self.muse_connected = True
        self.assertTrue(self.muse.dispatch())
        status, health2 = self.http("GET", "/v2/health", role="muse")
        self.assertTrue(health2["muse_gadget"]["connected"])
        self.assertEqual(health2["muse_gadget"]["queued"], 0)
        self.assertIsNotNone(health2["muse_gadget"]["last_delivered_at"])

        # Switch to degraded fallback mode (muse_gadget disabled):
        self.open_bridge(muse_enabled=False)
        status, health_off = self.http("GET", "/v2/health", role="muse")
        self.assertEqual(health_off["muse_gadget"], {"enabled": False})
        status, denied = self.http("POST", "/v2/requests",
                                   {"request_id": identifier(), "to": "muse", "text": "退化模式不可达"},
                                   role="grok")
        self.assertEqual((status, denied["error"]), (403, "route_not_allowed"))
        tools = {t["name"]: t for t in self.mcp("tools/list")["result"]["tools"]}
        self.assertEqual(tools["send_request"]["inputSchema"]["properties"]["to"], {"const": "grok"})
        # Legacy v1 submit and v2 sync submit both work again in degraded mode.
        status, v1_ok = self.http("POST", "/v1/muse/submit", {
            "chat": self.configuration["chat"], "request_id": identifier(), "text": "退化模式旧提交",
        }, role="muse")
        self.assertEqual((status, v1_ok["state"]), (200, "accepted"))
        status, v2_sync = self.http("POST", "/v2/requests",
                                    {"request_id": identifier(), "to": "dot", "text": "退化模式同步提交"},
                                    role="muse")
        self.assertEqual(status, 200)
        self.assertNotIn("delivery", v2_sync)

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
            "bot": "botbridge",
            "muse_token_sha256": hashlib.sha256(self.muse_token.encode()).hexdigest(),
            "grok_send_token_sha256": hashlib.sha256(self.grok_token.encode()).hexdigest(),
            "dot_mcp_key": self.mcp_key,
        }
        write_cfg({**base, "muse_gadget": {"enabled": True, "session_id": self.session_id}})
        self.assertTrue(load_server_config(cfg_path)["muse_gadget"]["enabled"])
        write_cfg({**base, "muse_gadget": {"enabled": False}})
        self.assertFalse(load_server_config(cfg_path)["muse_gadget"]["enabled"])

        for bad, pattern in (
            ({**base, "muse_gadget": {"enabled": "yes", "session_id": self.session_id}}, "invalid_muse_gadget_enabled"),
            ({**base, "muse_gadget": {"enabled": True, "session_id": "bad/id!"}}, "invalid_muse_gadget_session_id"),
            ({**base, "muse_gadget": {"enabled": True}}, "invalid_muse_gadget_session_id"),
            ({**base, "muse_gadget": {"enabled": True, "session_id": self.session_id, "extra": 1}}, "invalid_muse_gadget"),
            ({k: v for k, v in base.items() if k not in ("dot_mcp_key", "grok_send_token_sha256")}
             | {"muse_gadget": {"enabled": True, "session_id": self.session_id}}, "muse_gadget_requires_routing"),
        ):
            write_cfg(bad)
            with self.assertRaisesRegex(ValueError, pattern):
                load_server_config(cfg_path)

        # Verify seamless schema migration on an older routes SQLite file.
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
                VALUES (?,'muse','dot','old row',1,1,9999999999)""", ("f" * 32,))
        migrated = Router(legacy_routes, self.ledger, lambda: None, now=self.now, muse_enabled=True)
        self.assertEqual(migrated.result("muse", "f" * 32)["state"], "queued")
        self.assertEqual(migrated.muse_queue_health()["queued"], 0)

    def test_inbound_muse_delivered_has_no_reply_timeout_and_reply_is_recoverable(self):
        self.router.queue_limit = 1
        req1 = identifier()
        status, _ = self.http("POST", "/v2/requests", {"request_id": req1, "to": "muse", "text": "第一条"}, role="grok")
        self.assertEqual(status, 200)
        self.assertTrue(self.muse.dispatch())

        # Delivered Muse request does not consume outbound queue_limit and does not expire after hours.
        self.timestamp += 4 * 3600
        self.router.maintenance()
        status, still_delivered = self.http("GET", f"/v2/requests/{req1}", role="grok")
        self.assertEqual((status, still_delivered["state"]), (200, "delivered"))

        req2 = identifier()
        status, _ = self.http("POST", "/v2/requests", {"request_id": req2, "to": "muse", "text": "第二条"}, role="grok")
        self.assertEqual(status, 200)

        # Muse replies 4 hours later -> saved cleanly, and Muse can recover via reply_request_id.
        reply_id = identifier()
        status, saved = self.http("POST", "/v2/requests", {
            "request_id": reply_id, "to": "grok", "reply_to": req1, "text": "四小时后的答复",
        }, role="muse")
        self.assertEqual((status, saved["state"]), (200, "reply_saved"))
        status, recovered = self.http("GET", f"/v2/requests/{reply_id}", role="muse")
        self.assertEqual(status, 200)
        self.assertEqual(recovered, {"request_id": reply_id, "reply_to": req1, "state": "reply_saved"})
        status, grok_res = self.http("GET", f"/v2/requests/{req1}", role="grok")
        self.assertEqual((status, grok_res["state"], grok_res["reply"]), (200, "answered", "四小时后的答复"))

    def test_sync_grok_uses_readonly_peek_single_id_and_reconciles_missed_ack(self):
        req1 = identifier()
        req2 = identifier()
        self.http("POST", "/v2/requests", {"request_id": req1, "to": "grok", "text": "任务一"}, role="muse")
        self.http("POST", "/v2/requests", {"request_id": req2, "to": "grok", "text": "任务二"}, role="muse")
        run = self.wake_grok()
        self.router.dispatch_grok()
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        legacy1, legacy2 = pulled["messages"][0]["request_id"], pulled["messages"][1]["request_id"]

        # Background sync must not call write-locking ledger.view().
        with patch.object(self.ledger, "view", side_effect=AssertionError("must not call write view")):
            self.assertEqual(self.router.sync_grok_muse_replies(), 0)

        # Answering legacy1 only syncs legacy1 via single grok_id, not unrelated rows.
        self.grok_helper("answer", run, {"request_id": legacy1, "result_id": identifier(),
                                         "kind": "answer", "text": "结果一"})

        # Simulate cross-DB ack failure on first delivery, then automatic reconciliation on next sync.
        with patch.object(self.ledger, "acknowledge", side_effect=sqlite3.OperationalError("locked")):
            self.assertTrue(self.muse.dispatch())
        with self.ledger.transaction(write=False) as db:
            self.assertIsNone(self.ledger.request(db, legacy1)["delivered"])

        self.router.sync_grok_muse_replies()
        with self.ledger.transaction(write=False) as db:
            row = self.ledger.request(db, legacy1)
        self.assertIsNotNone(row["delivered"])
        self.assertEqual(row["delivered_kind"], "muse_gadget")

        # Unanswered legacy2 stays open without write churn.
        self.assertEqual(self.router.sync_grok_muse_replies(grok_id=legacy2), 0)

    def test_terminal_muse_push_failure_exposes_reply_on_recover(self):
        self.subscribe_dot()
        req = identifier()
        self.http("POST", "/v2/requests", {"request_id": req, "to": "dot", "text": "回包容灾"}, role="muse")
        self.dot.dispatch()
        event = self.dot_sent[-1][3]["data"]
        self.mcp("tools/call", {"name": "submit_reply", "arguments": {
            "request_id": req, "reply_token": event["reply_token"], "reply": "重要结论",
        }})

        # While queued, reply is strictly withheld.
        status, queued = self.http("GET", f"/v2/requests/{req}", role="muse")
        self.assertEqual((status, queued["muse_delivery"]), (200, "queued"))
        self.assertNotIn("reply", queued)

        # Once push terminally fails, recover/GET exposes the saved reply as fallback.
        self.muse_outcomes = [("failed", None, "http_400")]
        self.assertTrue(self.muse.dispatch())
        status, fallback = self.http("GET", f"/v2/requests/{req}", role="muse")
        self.assertEqual((status, fallback["state"], fallback["muse_delivery"]), (200, "answered", "failed"))
        self.assertEqual(fallback["reply"], "重要结论")

    def test_offline_backoff_attempts_guard_expired_accept_and_session_rebind(self):
        req = identifier()
        self.http("POST", "/v2/requests", {"request_id": req, "to": "muse", "text": "离线退避"}, role="grok")
        self.muse_outcomes = [
            ("offline", None, "not_connected"),
            ("offline", None, "not_connected"),
            ("offline", None, "not_connected"),
        ]
        # 1st offline -> 2s backoff; route_requests.attempts stays 0 so premature reply is rejected!
        self.assertTrue(self.muse.dispatch())
        status, err = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "grok", "reply_to": req, "text": "离线偷答",
        }, role="muse")
        self.assertEqual((status, err["error"]), (409, "request_not_delivered"))
        self.timestamp += 1
        self.assertFalse(self.muse.dispatch())
        self.timestamp += 1  # +2s total -> 2nd offline -> 4s backoff
        self.assertTrue(self.muse.dispatch())
        self.timestamp += 3
        self.assertFalse(self.muse.dispatch())
        self.timestamp += 1  # +4s -> 3rd offline -> 8s backoff
        self.assertTrue(self.muse.dispatch())
        self.timestamp += 7
        self.assertFalse(self.muse.dispatch())

        # Rebinding session_id fails old queued outbox items so they never leak into a new side chat.
        self.open_bridge(muse_enabled=True, session_id="22222222-2222-4333-8444-555555555555")
        self.timestamp += 20
        self.assertFalse(self.muse.dispatch())
        status, failed = self.http("GET", f"/v2/requests/{req}", role="grok")
        self.assertEqual((status, failed["state"], failed["error"]), (200, "delivery_failed", "session_id_changed"))

        # Delivery completing after request deadline must not leave outbox/request states diverged.
        req_exp = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_exp, "to": "muse", "text": "跨期送达"}, role="grok")
        job = self.router.claim_muse(session_id="22222222-2222-4333-8444-555555555555")
        self.timestamp += self.router.delivery_seconds + 1
        outcome, reason = self.router.muse_delivery(job["id"], "accepted", message_id="late-msg")
        self.assertEqual((outcome, reason), ("failed", "delivery_expired"))
        status, exp_state = self.http("GET", f"/v2/requests/{req_exp}", role="grok")
        self.assertEqual((status, exp_state["state"]), (200, "expired"))

    def test_offline_cooldown_skips_queued_backlog_until_expiry_or_probe_recovery(self):
        req1 = identifier()
        req2 = identifier()
        self.http("POST", "/v2/requests", {"request_id": req1, "to": "muse", "text": "积压一"}, role="grok")
        self.http("POST", "/v2/requests", {"request_id": req2, "to": "muse", "text": "积压二"}, role="grok")
        self.muse_connected = False
        self.muse_outcomes = [
            ("offline", None, "not_connected"),
            ("offline", None, "not_connected"),
        ]

        # 1st offline -> 2s cooldown; immediate 2nd dispatch() for queued backlog skips deliver.
        self.assertTrue(self.muse.dispatch())
        self.assertEqual(len(self.muse_sent), 1)
        self.timestamp += 1
        self.assertFalse(self.muse.dispatch())
        self.assertEqual(len(self.muse_sent), 1)

        # After 2s cooldown expires, dispatch resumes and hits 2nd offline -> 4s cooldown.
        self.timestamp += 1
        self.assertTrue(self.muse.dispatch())
        self.assertEqual(len(self.muse_sent), 2)
        self.timestamp += 1
        self.assertFalse(self.muse.dispatch())
        self.assertEqual(len(self.muse_sent), 2)

        # Once probe_status() observes connected=True, adapter cooldown clears immediately so req2
        # (whose router next_attempt is still t0) delivers without waiting; req1 resumes at t0+6.
        self.muse_connected = True
        self.assertEqual(
            self.muse.probe_status(force=True),
            {"connected": True, "muse_name": "测试Muse", "error": None},
        )
        self.assertTrue(self.muse.dispatch())
        self.assertEqual(len(self.muse_sent), 3)
        self.timestamp += 3
        self.assertTrue(self.muse.dispatch())
        self.assertEqual(len(self.muse_sent), 4)
        for req_id in (req1, req2):
            status, state = self.http("GET", f"/v2/requests/{req_id}", role="grok")
            self.assertEqual((status, state["state"]), (200, "delivered"))

        # dispatch() uses _bound_job_message so a 32 KiB escaped body keeps header & reply instructions.
        grok_big_req = identifier()
        status, _ = self.http(
            "POST",
            "/v2/requests",
            {"request_id": grok_big_req, "to": "muse", "text": '"' * (32 * 1024)},
            role="grok",
        )
        self.assertEqual(status, 200)
        self.assertTrue(self.muse.dispatch())
        sent_session, sent_message = self.muse_sent[-1]
        self.assertEqual(sent_session, self.session_id)
        sent_raw = (json.dumps({"session_id": sent_session, "message": sent_message}, ensure_ascii=False) + "\n").encode("utf-8")
        self.assertLessEqual(len(sent_raw), MAX_REQUEST_LINE)
        self.assertIn(f"[来源：Grok Bot] [新委托] [request_id：{grok_big_req}]", sent_message)
        self.assertIn("正文过长已截断", sent_message)
        self.assertIn(f"--to grok --reply-to {grok_big_req}", sent_message)

    def test_wake_instructions_adapt_to_legacy_four_way_and_six_way_modes(self):
        # 1. Six-way mode (muse_gadget enabled): source-agnostic and advertises both --to dot and --to muse.
        self.http("POST", "/v2/requests", {"request_id": identifier(), "to": "grok", "text": "六向测试"}, role="muse")
        self.router.dispatch_grok()
        run6 = self.ledger.next_wake()
        with patch("gb_muse.server.post", return_value={"runUuid": "r6"}) as post6:
            self.bridge.dispatch(run6)
        payload6 = post6.call_args.args[2]
        self.assertEqual(payload6["first_message"]["source"], "muse")
        self.assertIn("source（muse 或 dot）", payload6["instructions"])
        self.assertIn("grok-helper.json", payload6["instructions"])
        self.assertIn("grok-outbound.json", payload6["instructions"])
        self.assertIn("--to dot", payload6["instructions"])
        self.assertIn("--to muse", payload6["instructions"])
        serialized6 = json.dumps(payload6, ensure_ascii=False)
        self.assertNotIn(self.grok_token, serialized6)
        self.assertNotIn(self.muse_token, serialized6)

        # 2. Four-way degraded mode (muse_gadget disabled): advertises --to dot only, never --to muse.
        self.open_bridge(muse_enabled=False)
        self.ledger.settle_run(run6["id"], {"wake_id": run6["id"], "platform_id": "r6",
                                            "observed_at": self.timestamp, "grok": "exited"})
        self.http("POST", "/v2/requests", {"request_id": identifier(), "to": "grok", "text": "四向测试"}, role="muse")
        self.router.dispatch_grok()
        run4 = self.ledger.next_wake()
        with patch("gb_muse.server.post", return_value={"runUuid": "r4"}) as post4:
            self.bridge.dispatch(run4)
        payload4 = post4.call_args.args[2]
        self.assertIn("source（muse 或 dot）", payload4["instructions"])
        self.assertIn("grok-outbound.json", payload4["instructions"])
        self.assertIn("--to dot", payload4["instructions"])
        self.assertNotIn("--to muse", payload4["instructions"])

        # 3. Legacy two-way mode (no router): Muse-only wording without grok ask instructions.
        legacy_ledger = Ledger(self.directory / "two-way.sqlite3", self.configuration["chat"],
                               self.configuration["bot"], now=self.now)
        legacy_bridge = Bridge(self.configuration, legacy_ledger)
        legacy_ledger.submit(identifier(), "纯双端测试", None)
        run2 = legacy_ledger.next_wake()
        with patch("gb_muse.server.post", return_value={"runUuid": "r2"}) as post2:
            legacy_bridge.dispatch(run2)
        payload2 = post2.call_args.args[2]
        self.assertIn("来自已绑定的 Muse 聊天", payload2["instructions"])
        self.assertIn("grok-helper.json", payload2["instructions"])
        self.assertNotIn("grok-outbound.json", payload2["instructions"])
        self.assertNotIn("grok ask", payload2["instructions"])


if __name__ == "__main__":
    unittest.main()
