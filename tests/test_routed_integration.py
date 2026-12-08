import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.client import HTTPResponse
from io import BytesIO
import json
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from gb_muse import client
from gb_muse.dot_adapter import DotAdapter
from gb_muse.ledger import Ledger, Rejected
from gb_muse.router import Router
from gb_muse.server import Bridge, make_server


def identifier():
    return secrets.token_hex(16)


class MemorySocket:
    def __init__(self, body):
        self.body = body
        self.written = BytesIO()

    def makefile(self, *_args):
        return BytesIO(self.body)

    def sendall(self, data):
        self.written.write(data)


class MemoryServer:
    def __init__(self, _address, handler):
        self.handler = handler

    def request(self, method, path, headers, body):
        items = list(headers.items()) if isinstance(headers, dict) else list(headers)
        if not any(key.lower() == "host" for key, _ in items):
            items.insert(0, ("Host", "bridge.example.com"))
        if body is None:
            raw_body = b""
        else:
            raw_body = json.dumps(body).encode()
            if not any(key.lower() == "content-type" for key, _ in items):
                items.append(("Content-Type", "application/json"))
            items.append(("Content-Length", str(len(raw_body))))
        header_lines = [f"{method} {path} HTTP/1.0", *(f"{key}: {value}" for key, value in items)]
        incoming = MemorySocket(("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1") + raw_body)
        self.handler(incoming, ("127.0.0.1", 41000), self)
        response = HTTPResponse(MemorySocket(incoming.written.getvalue()))
        response.begin()
        result = response.read()
        return response.status, json.loads(result) if result else None


class RoutedIntegrationTests(unittest.TestCase):
    muse_token = "m" * 48
    grok_token = "g" * 48
    mcp_key = "d" * 48
    callback = "https://connectors.api.openai.com/events"
    event = "bridge.request.created"

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.timestamp = 1_760_000_000.0
        self.sent = []
        self.event_status = 204
        self.wait_for_delivery = None
        self.configuration = {
            "chat": "muse-side-chat",
            "bot": "grok-bot",
            "public_base": "https://bridge.example.com",
            "webhook_url": "https://grok.example.com/wake",
            "webhook_key": "fixture-webhook-key",
            "muse_token_sha256": hashlib.sha256(self.muse_token.encode()).hexdigest(),
            "grok_send_token_sha256": hashlib.sha256(self.grok_token.encode()).hexdigest(),
        }
        self.owner = identifier()
        self.open_bridge()

    def now(self):
        return self.timestamp

    def open_bridge(self):
        self.ledger = Ledger(self.directory / "legacy.sqlite3", self.configuration["chat"],
                             self.configuration["bot"], now=self.now)
        self.ledger.recover()
        self.bridge = Bridge(self.configuration, self.ledger)
        self.router = Router(self.directory / "routes.sqlite3", self.ledger, self.bridge.notify, now=self.now,
                             wait_slots=self.bridge.routed_waiters)
        self.dot = DotAdapter(self.router, self.directory / "dot.sqlite3", self.mcp_key,
                              deliver=self.deliver, now=self.now)
        self.bridge.router = self.router
        self.bridge.dot = self.dot
        with patch("gb_muse.server.ThreadingHTTPServer", MemoryServer):
            self.server = make_server(self.bridge, 0)

    def deliver(self, url, _secret, subscription_id, event_id, body):
        if body.get("type") == "verification":
            return 200, {"challenge": body["challenge"]}
        if self.wait_for_delivery:
            self.wait_for_delivery()
        self.sent.append((url, subscription_id, event_id, body))
        return self.event_status, None

    def http(self, method, path, body=None, *, role=None, headers=None):
        request_headers = {}
        if role == "muse":
            request_headers = {"Authorization": "Bearer " + self.muse_token,
                               "X-Bridge-Chat": self.configuration["chat"]}
        elif role == "grok":
            request_headers = {"Authorization": "Bearer " + self.grok_token}
        return self.server.request(method, path, {**request_headers, **(headers or {})}, body)

    def submit(self, role, to, text, *, request_id=None, reply_to=None):
        body = {"request_id": request_id or identifier(), "to": to, "text": text}
        if reply_to is not None:
            body["reply_to"] = reply_to
        status, response = self.http("POST", "/v2/requests", body, role=role)
        self.assertIn(status, (200, 201, 202), response)
        self.assertEqual(response["request_id"], body["request_id"])
        return body["request_id"]

    def result(self, role, request_id, wait=0):
        status, result = self.http("GET", f"/v2/requests/{request_id}?wait={wait}", role=role)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["request_id"], request_id)
        return result

    def mcp(self, method, params):
        status, data = self.http("POST", self.dot.mcp_path, {
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
        })
        self.assertEqual(status, 200, data)
        self.assertEqual(data["id"], 1)
        return data

    def subscribe(self, *, callback=None, ttl=120_000):
        response = self.mcp("events/subscribe", {
            "name": self.event,
            "arguments": {},
            "delivery": {"mode": "webhook", "url": callback or self.callback,
                         "secret": "whsec_" + base64.b64encode(b"s" * 32).decode()},
            "ttlMs": ttl,
        })
        self.assertIn("result", response)
        return response["result"]

    def dot_tool(self, name, **arguments):
        return self.mcp("tools/call", {"name": name, "arguments": arguments})

    def tool_result(self, name, **arguments):
        response = self.dot_tool(name, **arguments)
        self.assertIn("result", response)
        tool = response["result"]
        self.assertFalse(tool.get("isError"), tool)
        if "structuredContent" in tool:
            return tool["structuredContent"]
        return json.loads(tool["content"][0]["text"])

    def dot_reply(self, event, reply):
        return self.tool_result("submit_reply", request_id=event["request_id"],
                                reply_token=event["reply_token"], reply=reply)

    def wake_grok(self, *, handoff=True):
        if handoff:
            self.router.dispatch_grok()
        run = self.ledger.next_wake()
        self.assertIsNotNone(run, "No queued Grok wake")
        with patch("gb_muse.server.post", return_value={"runUuid": "test-run"}) as post:
            self.bridge.dispatch(run)
        url, key, payload = post.call_args.args
        self.assertEqual((url, key), (self.configuration["webhook_url"], self.configuration["webhook_key"]))
        return (payload["wake_id"], payload["helper_token"])

    def grok_helper(self, route, run, payload):
        wake, token = run
        status, response = self.http("POST", "/v1/grok/" + route, {
            "wake": wake, "owner": self.owner, **payload,
        }, headers={"Authorization": "Bearer " + token})
        self.assertEqual(status, 200, response)
        return response

    def test_muse_and_grok_can_delegate_text_to_dot_and_receive_out_of_order(self):
        self.subscribe()
        first = self.submit("muse", "dot", "请检查这个周末的计划。")
        second = self.submit("grok", "dot", "Summarize a second independent task.")
        self.dot.dispatch()
        self.dot.dispatch()
        events = {data["eventId"]: data["data"] for _, _, _, data in self.sent}
        self.assertEqual(set(events), {first, second})
        self.assertEqual(events[first]["text"], "请检查这个周末的计划。")
        self.assertEqual(events[second]["text"], "Summarize a second independent task.")
        self.assertEqual(self.result("muse", first)["state"], "delivered")
        self.assertEqual(self.result("grok", second)["state"], "delivered")

        snapshots = {first: Event(), second: Event()}
        original_snapshot = self.router.snapshot

        def observe(row, **kwargs):
            result = original_snapshot(row, **kwargs)
            if result["state"] == "delivered":
                snapshots[result["request_id"]].set()
            return result

        with patch.object(self.router, "snapshot", side_effect=observe):
            with ThreadPoolExecutor(max_workers=2) as pool:
                muse_wait = pool.submit(self.result, "muse", first, 8)
                grok_wait = pool.submit(self.result, "grok", second, 8)
                self.assertTrue(snapshots[first].wait(2))
                self.assertTrue(snapshots[second].wait(2))
                self.dot_reply(events[second], "Grok answer")
                self.assertEqual(grok_wait.result(timeout=3)["reply"], "Grok answer")
                self.assertFalse(muse_wait.done())
                self.dot_reply(events[first], "Muse answer")
                self.assertEqual(muse_wait.result(timeout=3)["reply"], "Muse answer")
        self.dot_reply(events[first], "Muse answer")
        conflicting_reply = self.dot_tool("submit_reply", request_id=first,
                                          reply_token=events[first]["reply_token"], reply="changed")
        self.assertTrue("error" in conflicting_reply or conflicting_reply["result"].get("isError"))
        self.assertEqual(self.result("muse", first)["reply"], "Muse answer")

    def test_muse_and_dot_can_delegate_to_grok_reusing_a_live_helper(self):
        first = self.submit("muse", "grok", "Muse sent this first.")
        run = self.wake_grok()
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        self.assertEqual(len(pulled["messages"]), 1)
        first_message = pulled["messages"][0]
        self.assertIn("Muse sent this first.", first_message["text"])

        second = identifier()
        submitted = self.tool_result("send_request", to="grok", text="Dot sent this second.",
                                     request_id=second)
        self.assertEqual(submitted["request_id"], second)
        self.router.dispatch_grok()
        self.assertIsNone(self.ledger.next_wake())
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        self.assertEqual(len(pulled["messages"]), 1)
        second_message = pulled["messages"][0]
        self.assertIn("Dot sent this second.", second_message["text"])
        for message, reply in ((second_message, "reply for Dot"), (first_message, "reply for Muse")):
            self.grok_helper("answer", run, {"request_id": message["request_id"],
                                            "result_id": identifier(), "text": reply, "kind": "answer"})

        self.assertEqual(self.tool_result("get_result", request_id=second)["reply"], "reply for Dot")
        self.assertEqual(self.result("muse", first)["reply"], "reply for Muse")

        followup = identifier()
        self.tool_result("send_request", to="grok", text="A related question.",
                         request_id=followup, reply_to=second)
        self.router.dispatch_grok()
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        followup_message = pulled["messages"][0]
        self.assertEqual(followup_message["reply_to"], second_message["request_id"])
        self.assertEqual(followup_message["original_result"], "reply for Dot")

    def test_expired_dot_subscription_queues_through_restart_and_leaves_grok_available(self):
        self.subscribe(ttl=90_000)
        self.timestamp += 100
        waiting = self.submit("muse", "dot", "Hold for the same Dot after expiry.")
        self.dot.dispatch()
        self.assertFalse(self.sent)
        self.assertEqual(self.result("muse", waiting)["state"], "queued")
        status, health = self.http("GET", "/v2/health", role="muse")
        self.assertEqual(status, 200, health)
        self.assertFalse(health["dot"]["subscribed"])
        self.assertEqual(health["queues"]["dot"]["queued"], 1)
        self.assertNotIn(self.callback, json.dumps(health))

        grok = self.submit("muse", "grok", "Grok can still take work.")
        run = self.wake_grok()
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        self.assertEqual(len(pulled["messages"]), 1)
        self.grok_helper("answer", run, {"request_id": pulled["messages"][0]["request_id"],
                                        "result_id": identifier(), "text": "Grok stayed available", "kind": "answer"})
        self.assertEqual(self.result("muse", grok)["reply"], "Grok stayed available")

        self.open_bridge()
        self.assertEqual(self.result("muse", waiting)["state"], "queued")
        self.subscribe()
        self.open_bridge()
        self.dot.dispatch()
        delivered = self.sent[-1][3]
        self.assertEqual(delivered["eventId"], waiting)
        self.dot_reply(delivered["data"], "Dot is back")
        self.open_bridge()
        self.assertEqual(self.result("muse", waiting)["reply"], "Dot is back")

    def test_grok_handoff_retries_the_same_request_after_commit_and_restart(self):
        request_id = self.submit("muse", "grok", "Keep this request through a handoff crash.")
        original_submit = self.ledger.submit

        def insert_then_fail(*args, **kwargs):
            original_submit(*args, **kwargs)
            raise sqlite3.OperationalError("interrupted after legacy commit")

        with patch.object(self.ledger, "submit", side_effect=insert_then_fail):
            with self.assertRaises(sqlite3.OperationalError):
                self.router.dispatch_grok()
        self.open_bridge()
        run = self.wake_grok()
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        self.assertEqual(len(pulled["messages"]), 1)
        self.grok_helper("answer", run, {"request_id": pulled["messages"][0]["request_id"],
                                        "result_id": identifier(), "kind": "answer", "text": "Recovered"})
        self.assertEqual(self.result("muse", request_id)["reply"], "Recovered")

    def test_grok_handoff_reconciles_committed_result_after_the_original_deadline(self):
        request_id = self.submit("muse", "grok", "Reconcile this after the delivery deadline.")
        original_submit = self.ledger.submit

        def insert_then_fail(*args, **kwargs):
            original_submit(*args, **kwargs)
            raise sqlite3.OperationalError("interrupted after legacy commit")

        with patch.object(self.ledger, "submit", side_effect=insert_then_fail):
            with self.assertRaises(sqlite3.OperationalError):
                self.router.dispatch_grok()

        run = self.wake_grok(handoff=False)
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        self.assertEqual(len(pulled["messages"]), 1)
        self.grok_helper("answer", run, {"request_id": pulled["messages"][0]["request_id"],
                                        "result_id": identifier(), "kind": "answer", "text": "Already answered"})
        self.timestamp += self.router.delivery_seconds + 1
        self.open_bridge()
        self.router.maintenance()
        with patch.object(self.ledger, "submit", wraps=self.ledger.submit) as submit:
            self.router.dispatch_grok()
            submit.assert_not_called()
        self.assertEqual(self.result("muse", request_id)["reply"], "Already answered")
        self.assertIsNone(self.ledger.next_wake())

    def test_uncommitted_grok_handoff_does_not_create_a_new_wake_after_deadline(self):
        request_id = self.submit("muse", "grok", "Expire if Grok never received this.")
        with patch.object(self.ledger, "submit", side_effect=sqlite3.OperationalError("before legacy commit")):
            with self.assertRaises(sqlite3.OperationalError):
                self.router.dispatch_grok()

        self.timestamp += self.router.delivery_seconds + 1
        self.open_bridge()
        self.router.maintenance()
        with self.assertLogs("gb_muse.router", level="WARNING") as logs:
            self.router.dispatch_grok()
        self.assertIn("error=request_not_found", logs.output[0])
        self.assertEqual(self.result("muse", request_id)["state"], "expired")
        self.assertIsNone(self.ledger.next_wake())

    def test_grok_late_result_does_not_reopen_an_expired_route(self):
        request_id = self.submit("muse", "grok", "Answer before the route expires.")
        run = self.wake_grok()
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        legacy_id = pulled["messages"][0]["request_id"]
        self.assertEqual(self.result("muse", request_id)["state"], "delivered")

        self.timestamp += 2 * self.router.delivery_seconds + self.router.reply_seconds
        self.assertEqual(self.result("muse", request_id)["state"], "expired")
        self.grok_helper("answer", run, {"request_id": legacy_id, "result_id": identifier(),
                                        "kind": "answer", "text": "Arrived at the deadline"})
        self.open_bridge()
        result = self.result("muse", request_id)
        self.assertEqual(result["state"], "expired")
        self.assertNotIn("reply", result)

    def test_grok_result_saved_before_deadline_survives_a_poll_after_deadline(self):
        request_id = self.submit("muse", "grok", "Save the reply before the route deadline.")
        run = self.wake_grok()
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        legacy_id = pulled["messages"][0]["request_id"]
        route_window = 2 * self.router.delivery_seconds + self.router.reply_seconds
        self.timestamp += route_window - 1
        self.grok_helper("answer", run, {"request_id": legacy_id, "result_id": identifier(),
                                        "kind": "answer", "text": "Saved before the deadline"})
        self.assertEqual(self.result("muse", request_id)["reply"], "Saved before the deadline")

        self.timestamp += 1
        self.open_bridge()
        result = self.result("muse", request_id)
        self.assertEqual(result["state"], "answered")
        self.assertEqual((result["reply"], result["kind"]), ("Saved before the deadline", "answer"))
        self.assertNotIn("saved", result)
        self.timestamp += 30
        self.assertEqual(self.result("muse", request_id), result)

    def test_grok_submit_that_crosses_the_deadline_stays_expired(self):
        request_id = self.submit("muse", "grok", "Do not reopen after the delivery deadline.")
        original = self.ledger.submit

        def cross_during_submit(*args, **kwargs):
            self.timestamp += self.router.delivery_seconds
            during = self.result("muse", request_id)
            self.assertEqual(during["state"], "expired")
            self.assertNotIn("reply", during)
            return original(*args, **kwargs)

        with patch.object(self.ledger, "submit", side_effect=cross_during_submit):
            self.router.dispatch_grok()
        run = self.wake_grok(handoff=False)
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        self.grok_helper("answer", run, {"request_id": pulled["messages"][0]["request_id"],
                                        "result_id": identifier(), "kind": "answer",
                                        "text": "Saved on the closed deadline"})
        self.open_bridge()
        closed = self.result("muse", request_id)
        self.assertEqual(closed["state"], "expired")
        self.assertNotIn("reply", closed)

    def test_slow_grok_observation_keeps_the_projection_from_when_it_started(self):
        request_id = self.submit("muse", "grok", "This poll starts before the deadline.")
        run = self.wake_grok()
        self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        window = 2 * self.router.delivery_seconds + self.router.reply_seconds
        self.timestamp += window - 1
        original = self.router.grok_view

        def slow(grok_id):
            self.timestamp += 30
            return {"state": "waiting", "request_id": grok_id}

        self.router.grok_view = slow
        self.assertEqual(self.result("muse", request_id)["state"], "delivered")
        self.router.grok_view = original
        self.assertEqual(self.result("muse", request_id)["state"], "expired")

    def test_grok_late_result_preserves_legacy_delivery_failure(self):
        request_id = self.submit("muse", "grok", "Keep the legacy failure terminal.")
        run = self.wake_grok()
        pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
        legacy_id = pulled["messages"][0]["request_id"]
        self.timestamp += self.ledger.reply_seconds
        self.ledger.settle_run(run[0], {"wake_id": run[0], "platform_id": "test-run",
                                        "observed_at": self.timestamp, "grok": "exited"})
        failure = self.result("muse", request_id)
        self.assertEqual(failure["state"], "delivery_failed")

        self.grok_helper("answer", run, {"request_id": legacy_id, "result_id": identifier(),
                                        "kind": "answer", "text": "Arrived after failure"})
        self.open_bridge()
        self.assertEqual(self.result("muse", request_id), failure)

    def test_mcp_long_wait_shares_the_route_waiter_limit(self):
        request_id = identifier()
        queued = self.tool_result("send_request", to="grok", request_id=request_id,
                                  text="Return immediately when every wait slot is busy.")
        self.assertEqual(queued["state"], "queued")
        for _ in range(12):
            self.assertTrue(self.bridge.routed_waiters.acquire(blocking=False))
        try:
            started = time.monotonic()
            result = self.tool_result("get_result", request_id=request_id, wait_seconds=8)
            self.assertLess(time.monotonic() - started, 1)
            self.assertEqual(result["state"], "queued")
        finally:
            for _ in range(12):
                self.bridge.routed_waiters.release()

    def test_legacy_mcp_batch_over_the_cap_is_rejected(self):
        batch = [{"jsonrpc": "2.0", "id": index, "method": "ping"} for index in range(9)]
        status, response = self.http("POST", self.dot.mcp_path, batch)
        self.assertEqual((status, response["error"]), (400, "invalid_batch"))
        status, response = self.http("POST", self.dot.mcp_path, batch[:8])
        self.assertEqual(status, 200, response)
        self.assertEqual([item["result"] for item in response], [{}] * 8)

    def test_grok_worker_dispatches_while_dot_callback_is_still_blocked(self):
        self.subscribe()
        dot_receiving = Event()
        release_dot = Event()
        grok_offered = Event()
        self.router.notify = grok_offered.set

        def slow_callback():
            dot_receiving.set()
            self.assertTrue(release_dot.wait(4))

        self.wait_for_delivery = slow_callback
        dot_id = self.submit("muse", "dot", "Dot callback stalls.")
        with ThreadPoolExecutor(max_workers=2) as pool:
            dot_worker = pool.submit(self.bridge.route_worker, "dot")
            grok_worker = pool.submit(self.bridge.route_worker, "grok")
            try:
                self.assertTrue(dot_receiving.wait(2))
                grok_id = self.submit("muse", "grok", "Grok still receives immediately.")
                self.assertTrue(grok_offered.wait(2))
                run = self.wake_grok(handoff=False)
                pulled = self.grok_helper("pull", run, {"pull_id": identifier(), "limit": 4})
                self.assertEqual(pulled["messages"][0]["text"], "Grok still receives immediately.")
                self.grok_helper("answer", run, {"request_id": pulled["messages"][0]["request_id"],
                                                "result_id": identifier(), "text": "Grok answered", "kind": "answer"})
                self.assertEqual(self.result("muse", grok_id)["reply"], "Grok answered")
                self.assertEqual(self.result("muse", dot_id)["state"], "queued")
            finally:
                self.bridge.stop.set()
                release_dot.set()
            dot_worker.result(timeout=2)
            grok_worker.result(timeout=2)

    def test_dot_followup_carries_context_scoped_to_the_same_origin_and_target(self):
        self.subscribe()
        first = self.submit("muse", "dot", "What time does the workshop start?")
        self.dot.dispatch()
        self.dot_reply(self.sent[-1][3]["data"], "The workshop starts at 10:00.")

        followup = self.submit("muse", "dot", "What time should people arrive?", reply_to=first)
        self.dot.dispatch()
        metadata = self.sent[-1][3]["data"]
        self.assertEqual(metadata["request_id"], followup)
        self.assertEqual(metadata["reply_to"], first)
        self.assertEqual(metadata["previous"], {
            "text": "What time does the workshop start?",
            "reply": "The workshop starts at 10:00.",
        })

    def test_dot_followup_retry_keeps_the_first_payload_after_an_earlier_reply_arrives(self):
        self.subscribe()
        original = self.submit("muse", "dot", "What time does the workshop start?")
        self.dot.dispatch()
        original_data = self.sent[-1][3]["data"]

        followup = self.submit("muse", "dot", "When should we arrive?", reply_to=original)
        self.event_status = 503
        self.dot.dispatch()
        first_attempt = self.sent[-1]
        self.assertEqual(first_attempt[2], followup)
        self.assertEqual(first_attempt[3]["data"]["previous"], {"text": "What time does the workshop start?"})

        self.dot_reply(original_data, "It starts at 10:00.")
        self.timestamp += 45
        self.open_bridge()
        self.event_status = 204
        self.dot.dispatch()
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(self.sent[-1], first_attempt)
        self.assertEqual(self.result("muse", followup)["state"], "delivered")

    def test_dot_callback_gone_waits_for_a_new_subscription_then_delivers_the_same_request(self):
        self.subscribe()
        request_id = self.submit("grok", "dot", "Hold this for a replacement subscription.")
        self.event_status = 410
        self.dot.dispatch()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.result("grok", request_id)["state"], "queued")
        status, health = self.http("GET", "/v2/health", role="grok")
        self.assertEqual(status, 200)
        self.assertFalse(health["dot"]["subscribed"])

        self.timestamp += 45
        self.open_bridge()
        self.dot.dispatch()
        self.assertEqual(len(self.sent), 1)
        self.event_status = 204
        renewed_callback = "https://connectors.api.openai.com/reestablished"
        self.subscribe(callback=renewed_callback)
        self.dot.dispatch()
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.sent[-1][0], renewed_callback)
        self.assertEqual(self.sent[-1][2:], self.sent[0][2:])
        self.dot_reply(self.sent[-1][3]["data"], "Delivered after re-subscribe")
        self.assertEqual(self.result("grok", request_id)["reply"], "Delivered after re-subscribe")

    def test_retry_keeps_one_identity_and_expired_queued_work_is_not_dispatched(self):
        self.subscribe()
        request_id = identifier()
        self.submit("muse", "dot", "Please retry safely.", request_id=request_id)
        self.event_status = 503
        self.dot.dispatch()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.result("muse", request_id)["state"], "queued")
        with ThreadPoolExecutor(max_workers=4) as pool:
            again = lambda _: self.submit("muse", "dot", "Please retry safely.", request_id=request_id)
            self.assertEqual(list(pool.map(again, range(4))), [request_id] * 4)
        self.dot.dispatch()
        self.assertEqual(len(self.sent), 1)
        self.event_status = 204
        self.timestamp += 45
        self.dot.dispatch()
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.sent[0], self.sent[1])
        self.assertEqual(self.result("muse", request_id)["state"], "delivered")

        self.timestamp += 120
        stale = self.submit("muse", "dot", "Expire before Dot returns.")
        self.timestamp += 86_400
        self.subscribe()
        self.dot.dispatch()
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.result("muse", stale)["state"], "expired")

    def test_dot_late_success_does_not_reopen_an_expired_route(self):
        for run_maintenance in (False, True):
            with self.subTest(run_maintenance=run_maintenance):
                request_id = self.submit("muse", "dot", "Expire with a callback in flight.")
                self.assertEqual(self.router.claim_dot()["request_id"], request_id)
                self.timestamp += self.router.delivery_seconds
                if run_maintenance:
                    with self.assertLogs("gb_muse.router", level="WARNING"):
                        self.router.maintenance()
                self.assertEqual(self.result("muse", request_id)["state"], "expired")
                self.router.dot_delivery(request_id, "accepted")
                self.assertEqual(self.result("muse", request_id)["state"], "expired")

    def test_dot_reply_and_success_receipt_preserve_closed_routes(self):
        for outcome, state in (("queued", "expired"), ("delivered", "expired"),
                               ("failed", "delivery_failed")):
            with self.subTest(outcome=outcome):
                request_id = self.submit("muse", "dot", "Reply attempt after closure.")
                job = self.router.claim_dot()
                self.assertEqual(job["request_id"], request_id)
                if outcome == "delivered":
                    self.router.dot_delivery(request_id, "accepted")
                    self.timestamp += self.router.reply_seconds
                elif outcome == "failed":
                    self.router.dot_delivery(request_id, "failed")
                else:
                    self.timestamp += self.router.delivery_seconds
                closed = self.result("muse", request_id)
                self.assertEqual(closed["state"], state)
                reply_token = job["reply_token"]
                with self.assertRaises(Rejected) as rejected:
                    self.router.answer_dot(request_id, reply_token, "Late reply")
                self.assertEqual((rejected.exception.code, rejected.exception.status), ("request_closed", 409))
                tool = self.dot_tool("submit_reply", request_id=request_id,
                                     reply_token=reply_token, reply="Late reply")["result"]
                self.assertTrue(tool["isError"])
                self.assertEqual(tool["structuredContent"], {"error": "request_closed"})
                self.router.dot_delivery(request_id, "accepted")
                self.assertEqual(self.result("muse", request_id), closed)

    def test_routed_credentials_cannot_read_or_modify_another_actors_request(self):
        payload = {"request_id": identifier(), "to": "dot", "text": "Muse private request"}
        status, _ = self.http("POST", "/v2/requests", payload)
        self.assertEqual(status, 401)
        status, _ = self.http("POST", "/v2/requests", payload, role="muse",
                              headers={"X-Bridge-Chat": "another-chat"})
        self.assertEqual(status, 403)
        first = self.submit("muse", "dot", payload["text"], request_id=payload["request_id"])
        status, _ = self.http("GET", f"/v2/requests/{first}", role="grok")
        self.assertIn(status, (403, 404))
        status, _ = self.http("POST", "/v2/requests", {**payload, "text": "changed"}, role="muse")
        self.assertEqual(status, 409)
        response = self.dot_tool("get_result", request_id=first)
        self.assertTrue("error" in response or response["result"].get("isError"))

        second = self.submit("grok", "dot", "Grok private request")
        status, _ = self.http("GET", f"/v2/requests/{second}", role="muse")
        self.assertIn(status, (403, 404))
        steal = self.http("POST", "/v2/requests", {**payload, "request_id": identifier(), "reply_to": second},
                          role="muse")
        self.assertIn(steal[0], (403, 404))
        prohibited = self.dot_tool("send_request", to="muse", text="Must remain unavailable.",
                                   request_id=identifier())
        self.assertTrue("error" in prohibited or prohibited["result"].get("isError"))
        status, _ = self.http("POST", "/mcp/wrong", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertIn(status, (401, 404))

    def test_unicode_chat_header_round_trips_and_rejects_malformed_or_duplicate_headers(self):
        unicode_chat = "月薪/侧聊 100%+1"
        encoded_chat = client.encode_chat_header(unicode_chat)
        self.assertTrue(encoded_chat.isascii())
        cfg = {**self.configuration, "chat": unicode_chat}
        ledger = Ledger(self.directory / "unicode-legacy.sqlite3", cfg["chat"], cfg["bot"], now=self.now)
        bridge = Bridge(cfg, ledger)
        router = Router(self.directory / "unicode-routes.sqlite3", ledger, bridge.notify, now=self.now,
                        wait_slots=bridge.routed_waiters)
        dot = DotAdapter(router, self.directory / "unicode-dot.sqlite3", self.mcp_key,
                         deliver=self.deliver, now=self.now)
        bridge.router = router
        bridge.dot = dot

        with patch("gb_muse.server.ThreadingHTTPServer", MemoryServer):
            memory = make_server(bridge, 0)
        payload = {"request_id": identifier(), "to": "dot", "text": "中文聊天请求"}
        auth_ok = ("Authorization", "Bearer " + self.muse_token)
        auth_bad = ("Authorization", "Bearer " + "x" * 48)

        # Invalid percent-encoding or duplicate headers must still authenticate the token first (401 before 403).
        status, error = memory.request("POST", "/v2/requests", [auth_bad, ("X-Bridge-Chat", "%E6%9C")], payload)
        self.assertEqual((status, error["error"]), (401, "unauthorized"))
        status, error = memory.request("POST", "/v2/requests", [auth_ok, ("X-Bridge-Chat", "%E6%9C")], payload)
        self.assertEqual((status, error["error"]), (403, "wrong_chat"))
        status, error = memory.request("POST", "/v2/requests", [auth_bad, ("X-Bridge-Chat", encoded_chat),
                                                                ("X-Bridge-Chat", encoded_chat)], payload)
        self.assertEqual((status, error["error"]), (401, "unauthorized"))
        status, error = memory.request("POST", "/v2/requests", [auth_ok, ("X-Bridge-Chat", encoded_chat),
                                                                ("X-Bridge-Chat", encoded_chat)], payload)
        self.assertEqual((status, error["error"]), (403, "wrong_chat"))
        status, error = memory.request("POST", "/v2/requests",
                                       [auth_ok, ("X-Bridge-Chat", client.encode_chat_header("其他侧聊"))], payload)
        self.assertEqual((status, error["error"]), (403, "wrong_chat"))

        status, health = memory.request("GET", "/v2/health", [auth_ok, ("X-Bridge-Chat", encoded_chat)], None)
        self.assertEqual((status, health["state"]), (200, "ready"))

        # Verify real http.client -> ThreadingHTTPServer round-trip does not hit Latin-1 header encoding errors.
        with make_server(bridge, 0) as server:
            serving = Thread(target=server.serve_forever, daemon=True)
            serving.start()
            try:
                muse_cfg = {"base": f"http://127.0.0.1:{server.server_port}", "allow_local": True,
                            "chat": unicode_chat, "token": self.muse_token}
                journal = client.Journal(self.directory / "unicode-client.sqlite3")
                outputs = []

                def answer_when_queued():
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        job = router.claim_dot()
                        if job is not None:
                            router.dot_delivery(job["request_id"], "accepted")
                            router.answer_dot(job["request_id"], job["reply_token"], "中文侧聊回执成功")
                            return
                        time.sleep(0.01)

                responder = Thread(target=answer_when_queued, daemon=True)
                responder.start()
                ask_args = SimpleNamespace(to="dot", text="验证非 Latin-1 聊天头", reply_to=None, timeout=5)
                with patch.object(client, "emit", side_effect=lambda data, stream=None: outputs.append((stream, data))):
                    code = client.perform("muse", "ask", ask_args, muse_cfg, journal)
                responder.join(timeout=2)
                self.assertEqual(code, 0)
                stdout_results = [data for stream, data in outputs if stream is None]
                self.assertEqual(stdout_results[-1]["state"], "answered")
                self.assertEqual(stdout_results[-1]["reply"], "中文侧聊回执成功")
                self.assertEqual(journal.incomplete(), [])
            finally:
                server.shutdown()
                serving.join(timeout=2)

    def test_idle_router_claims_skip_write_lock_wake_worker_drains_backlog_and_await_result_wakes(self):
        # 1. Idle claim_dot / claim_dot_reply / dispatch_grok do not open write connections.
        with patch.object(self.router, "connect", side_effect=AssertionError("unexpected write connect")):
            self.assertIsNone(self.router.claim_dot())
            self.assertIsNone(self.router.claim_dot_reply())
            self.assertFalse(self.router.dispatch_grok())

        # 2. Wire stop/changed/wake on Router for event-driven _await_result & route_worker.
        bridge = Bridge(self.configuration, self.ledger)
        router = Router(
            self.directory / "wake-routes.sqlite3", self.ledger, bridge.notify, now=self.now,
            wait_slots=bridge.routed_waiters, stop=bridge.stop, changed=bridge.changed, wake=bridge.wake_worker,
        )
        dot = DotAdapter(router, self.directory / "wake-dot.sqlite3", self.mcp_key, deliver=self.deliver, now=self.now)
        bridge.router = router
        bridge.dot = dot
        sub = dot.subscribe({
            "name": self.event, "arguments": {},
            "delivery": {"mode": "webhook", "url": self.callback,
                         "secret": "whsec_" + base64.b64encode(b"s" * 32).decode()},
            "ttlMs": 120_000,
        })
        self.assertIn("id", sub)

        # _await_result wakes immediately on answer_dot() instead of sleeping out wait=8.
        req1 = identifier()
        router.submit("muse", "dot", req1, "即时唤醒测试")
        job1 = router.claim_dot()
        router.dot_delivery(req1, "accepted")
        with ThreadPoolExecutor(max_workers=2) as pool:
            waiter = pool.submit(router.result, "muse", req1, 8)
            time.sleep(0.05)
            started = time.monotonic()
            router.answer_dot(req1, job1["reply_token"], "立即回执")
            res1 = waiter.result(timeout=1.5)
            elapsed = time.monotonic() - started
        self.assertEqual((res1["state"], res1["reply"]), ("answered", "立即回执"))
        self.assertLess(elapsed, 0.4)

        # _await_result exits immediately when bridge.stop is set.
        req2 = identifier()
        router.submit("muse", "dot", req2, "停机立即退出")
        with ThreadPoolExecutor(max_workers=1) as pool:
            waiter2 = pool.submit(router.result, "muse", req2, 8)
            time.sleep(0.05)
            started = time.monotonic()
            bridge.stop.set()
            bridge.wake_worker(None)
            res2 = waiter2.result(timeout=1.5)
            stop_elapsed = time.monotonic() - started
        self.assertEqual(res2["state"], "queued")
        self.assertLess(stop_elapsed, 0.4)

        # 3. route_worker("dot") wakes immediately via wake_worker and drains 5 items in one batch.
        bridge.stop.clear()
        self.sent.clear()
        delivered_all = Event()

        def count_deliver(url, secret, sub_id, event_id, body):
            status, resp = self.deliver(url, secret, sub_id, event_id, body)
            if body.get("type") != "verification" and len(self.sent) >= 5:
                delivered_all.set()
            return status, resp

        dot.deliver = count_deliver
        worker = Thread(target=bridge.route_worker, args=("dot",), daemon=True)
        worker.start()
        try:
            time.sleep(0.05)  # let route_worker enter wait_worker("dot", 0.5)
            started = time.monotonic()
            for idx in range(5):
                router.submit("muse", "dot", identifier(), f"批量排空 {idx}")
            self.assertTrue(delivered_all.wait(1.0))
            self.assertLess(time.monotonic() - started, 0.45)
        finally:
            bridge.stop.set()
            bridge.wake_worker(None)
            worker.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
