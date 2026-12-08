import base64
from contextlib import closing
import hashlib
from http.client import HTTPResponse
from io import BytesIO
import json
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from gb_muse.dot_adapter import DotAdapter, EVENT, REPLY_EVENT
from gb_muse.grok_cli_adapter import GrokCliAdapter
from gb_muse.ledger import Ledger, Rejected
from gb_muse.muse_adapter import MuseAdapter
from gb_muse.router import DOT_REPLY_DELIVERY_SECONDS, DOT_REPLY_MAX_ATTEMPTS, Router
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


class DotAsyncReplyIntegrationTests(unittest.TestCase):
    muse_token = "m" * 48
    grok_token = "g" * 48
    mcp_key = "d" * 48
    callback = "https://connectors.api.openai.com/events"
    muse_session = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    grok_target = "12345678-1234-4123-8123-123456789abc"

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.timestamp = 1_760_000_000.0
        self.owner = identifier()
        self.dot_sent = []
        self.dot_status_by_event = {EVENT: 204, REPLY_EVENT: 204}
        self.muse_sent = []
        self.muse_deliver = self._accept_muse
        self.grok_sent = []
        self.grok_deliver = self._accept_grok
        self.grok_reconcile = lambda _cmd, _target, _header: ("not_found", None, None)
        self.configuration = {
            "chat": "muse-side-chat",
            "bot": "grok-bot",
            "public_base": "https://bridge.example.com",
            "webhook_url": "https://grok.example.com/wake",
            "webhook_key": "fixture-webhook-key",
            "muse_token_sha256": hashlib.sha256(self.muse_token.encode()).hexdigest(),
            "grok_send_token_sha256": hashlib.sha256(self.grok_token.encode()).hexdigest(),
        }
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True)

    def now(self):
        return self.timestamp

    def _accept_muse(self, _socket, session_id, message):
        self.muse_sent.append((session_id, message))
        return "accepted", f"muse-msg-{len(self.muse_sent)}", None

    def _accept_grok(self, _command, target, message):
        self.grok_sent.append((target, message))
        return "accepted", f"t{len(self.grok_sent)}u", None

    def _deliver_dot(self, url, _secret, subscription_id, event_id, body):
        if body.get("type") == "verification":
            return 200, {"challenge": body["challenge"]}
        self.dot_sent.append((url, subscription_id, event_id, body))
        return self.dot_status_by_event.get(body.get("name"), 204), None

    def open_bridge(self, *, muse_enabled=True, grok_cli_enabled=True, grok_target=None, muse_session=None):
        self.ledger = Ledger(
            self.directory / "legacy.sqlite3",
            self.configuration["chat"],
            self.configuration["bot"],
            now=self.now,
        )
        self.ledger.recover()
        self.bridge = Bridge(self.configuration, self.ledger)
        target = grok_target if grok_target is not None else self.grok_target
        session = muse_session if muse_session is not None else self.muse_session
        self.router = Router(
            self.directory / "routes.sqlite3",
            self.ledger,
            self.bridge.notify,
            now=self.now,
            wait_slots=self.bridge.routed_waiters,
            muse_enabled=muse_enabled,
            muse_session_id=session if muse_enabled else None,
            grok_cli_enabled=grok_cli_enabled,
            grok_cli_target=target if grok_cli_enabled else None,
            grok_cli_command="gbot" if grok_cli_enabled else None,
        )
        self.dot = DotAdapter(
            self.router,
            self.directory / "dot.sqlite3",
            self.mcp_key,
            deliver=self._deliver_dot,
            now=self.now,
        )
        self.muse = MuseAdapter(
            self.router, session, deliver=lambda s, sid, msg: self.muse_deliver(s, sid, msg),
            probe=lambda _s: {"connected": True, "muse_name": "测试Muse", "error": None},
            now=self.now,
        ) if muse_enabled else None
        self.grok_cli = GrokCliAdapter(
            self.router, target,
            deliver=lambda cmd, tgt, msg: self.grok_deliver(cmd, tgt, msg),
            reconcile=lambda cmd, tgt, hdr: self.grok_reconcile(cmd, tgt, hdr),
            probe=lambda _c, _t: {"connected": True, "bot_id": target, "bot_name": "Botbridge", "error": None},
            now=self.now,
        ) if grok_cli_enabled else None
        self.bridge.router = self.router
        self.bridge.dot = self.dot
        self.bridge.muse = self.muse
        self.bridge.grok_cli = self.grok_cli
        with patch("gb_muse.server.ThreadingHTTPServer", MemoryServer):
            self.server = make_server(self.bridge, 0)

    def http(self, method, path, body=None, *, role=None, headers=None):
        request_headers = {}
        if role == "muse":
            request_headers = {
                "Authorization": "Bearer " + self.muse_token,
                "X-Bridge-Chat": self.configuration["chat"],
            }
        elif role == "grok":
            request_headers = {"Authorization": "Bearer " + self.grok_token}
        return self.server.request(method, path, {**request_headers, **(headers or {})}, body)

    def mcp(self, method, params):
        status, data = self.http("POST", self.dot.mcp_path, {
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
        })
        self.assertEqual(status, 200, data)
        return data

    def subscribe(self, name, *, callback=None, ttl=3600_000):
        res = self.mcp("events/subscribe", {
            "name": name,
            "arguments": {},
            "delivery": {
                "mode": "webhook",
                "url": callback or self.callback,
                "secret": "whsec_" + base64.b64encode(b"s" * 32).decode(),
            },
            "ttlMs": ttl,
        })
        self.assertIn("result", res, res)
        return res["result"]

    def tool(self, name, **arguments):
        res = self.mcp("tools/call", {"name": name, "arguments": arguments})["result"]
        self.assertFalse(res.get("isError"), res)
        return res["structuredContent"]

    def test_dot_to_grok_cli_and_muse_push_async_replies_even_after_long_delay(self):
        self.subscribe(EVENT)
        reply_sub = self.subscribe(REPLY_EVENT)

        # 1. Dot -> Grok CLI (reproduces the 14-minute audit reply scenario)
        grok_req = identifier()
        self.assertEqual(
            self.tool("send_request", to="grok", request_id=grok_req, text="查一下推送审计记录")["state"],
            "queued",
        )
        self.assertTrue(self.grok_cli.dispatch())
        self.assertEqual(len(self.grok_sent), 1)

        # 15 minutes later (past the 10-minute delivery_seconds), Grok replies with --reply-to.
        self.timestamp += 900
        status, saved = self.http(
            "POST", "/v2/requests",
            {"request_id": identifier(), "to": "dot", "reply_to": grok_req, "text": "一共查到 12 条记录"},
            role="grok",
        )
        self.assertEqual((status, saved["state"]), (200, "reply_saved"))

        # Dot receives bridge.request.answered automatically on dispatch.
        self.dot.dispatch()
        self.assertEqual(len(self.dot_sent), 1)
        _url, sub_id, event_id, body = self.dot_sent[-1]
        self.assertEqual(sub_id, reply_sub["id"])
        self.assertEqual(event_id, "ans_" + grok_req)
        self.assertEqual(body["name"], REPLY_EVENT)
        self.assertEqual(body["data"], {
            "request_id": grok_req,
            "target": "grok",
            "state": "answered",
            "reply": "一共查到 12 条记录",
            "kind": "answer",
        })
        self.assertNotIn("reply_token", body["data"])
        # get_result remains available as fallback and agrees with pushed reply.
        self.assertEqual(self.tool("get_result", request_id=grok_req)["reply"], "一共查到 12 条记录")

        # 2. Dot -> Muse Gadget
        muse_req = identifier()
        self.assertEqual(
            self.tool("send_request", to="muse", request_id=muse_req, text="核查今早定时任务")["state"],
            "queued",
        )
        self.assertTrue(self.muse.dispatch())
        self.timestamp += 900
        status, saved = self.http(
            "POST", "/v2/requests",
            {"request_id": identifier(), "to": "dot", "reply_to": muse_req, "text": "截至 10:42 未发现直发"},
            role="muse",
        )
        self.assertEqual((status, saved["state"]), (200, "reply_saved"))

        self.dot.dispatch()
        self.assertEqual(len(self.dot_sent), 2)
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": muse_req,
            "target": "muse",
            "state": "answered",
            "reply": "截至 10:42 未发现直发",
            "kind": "answer",
        })
        self.assertEqual(self.tool("get_result", request_id=muse_req)["reply"], "截至 10:42 未发现直发")

    def test_dot_to_grok_degraded_webhook_pushes_reply_acks_ledger_and_supports_followup(self):
        self.open_bridge(muse_enabled=False, grok_cli_enabled=False)
        self.subscribe(EVENT)
        self.subscribe(REPLY_EVENT)

        req = identifier()
        self.tool("send_request", to="grok", request_id=req, text="退化模式下查日志")
        self.router.dispatch_grok()
        wake = self.ledger.next_wake()
        with patch("gb_muse.server.post", return_value={"runUuid": "run-1"}):
            self.bridge.dispatch(wake)
        status, pulled = self.http(
            "POST", "/v1/grok/pull",
            {"wake": wake["id"], "owner": self.owner, "pull_id": identifier(), "limit": 4},
            headers={"Authorization": "Bearer " + wake["secret"]},
        )
        self.assertEqual(status, 200)
        legacy_id = pulled["messages"][0]["request_id"]

        # Helper answers with kind=question; server immediately syncs into dot_outbox.
        status, ans = self.http(
            "POST", "/v1/grok/answer",
            {
                "wake": wake["id"], "owner": self.owner,
                "request_id": legacy_id, "result_id": identifier(),
                "kind": "question", "text": "需要查哪个时间段？",
            },
            headers={"Authorization": "Bearer " + wake["secret"]},
        )
        self.assertEqual((status, ans["state"]), (200, "saved"))

        self.dot.dispatch()
        self.assertEqual(len(self.dot_sent), 1)
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": req,
            "target": "grok",
            "state": "answered",
            "reply": "需要查哪个时间段？",
            "kind": "question",
        })
        # Cross-ledger ACK marks legacy request delivered via dot_event.
        with self.ledger.transaction(write=False) as db:
            legacy_row = db.execute("SELECT delivered, delivered_kind FROM requests WHERE id=?", (legacy_id,)).fetchone()
        self.assertIsNotNone(legacy_row["delivered"])
        self.assertEqual(legacy_row["delivered_kind"], "dot_event")

        # Follow-up from Dot still links to original legacy request and preserves original_result.
        followup = identifier()
        self.tool("send_request", to="grok", request_id=followup, reply_to=req, text="查昨晚 00:46 到今天 01:01")
        self.router.dispatch_grok()
        status, pulled2 = self.http(
            "POST", "/v1/grok/pull",
            {"wake": wake["id"], "owner": self.owner, "pull_id": identifier(), "limit": 4},
            headers={"Authorization": "Bearer " + wake["secret"]},
        )
        self.assertEqual(status, 200)
        self.assertEqual(pulled2["messages"][0]["reply_to"], legacy_id)
        self.assertEqual(pulled2["messages"][0]["original_result"], "需要查哪个时间段？")

    def test_late_reply_subscription_restart_retry_and_outbox_expiry_fallback(self):
        # Subscribe only to EVENT initially; reply waits durably in dot_outbox.
        self.subscribe(EVENT)
        req1 = identifier()
        self.tool("send_request", to="grok", request_id=req1, text="先发一单")
        self.grok_cli.dispatch()
        self.http(
            "POST", "/v2/requests",
            {"request_id": identifier(), "to": "dot", "reply_to": req1, "text": "结果已就绪"},
            role="grok",
        )
        self.dot.dispatch()
        self.assertEqual(self.dot_sent, [])
        status, health = self.http("GET", "/v2/health", role="grok")
        self.assertEqual(status, 200)
        self.assertTrue(health["dot"]["subscribed"])
        self.assertFalse(health["dot"]["events"][REPLY_EVENT]["subscribed"])
        self.assertEqual(health["queues"]["dot"]["queued"], 1)
        # Fallback get_result still works even before REPLY_EVENT is subscribed.
        self.assertEqual(self.tool("get_result", request_id=req1)["reply"], "结果已就绪")

        # Restart bridge and subscribe REPLY_EVENT 5 minutes later; queued reply delivers with retry.
        self.timestamp += 300
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True)
        self.subscribe(REPLY_EVENT)
        self.dot_status_by_event[REPLY_EVENT] = 503
        self.dot.dispatch()
        self.assertEqual(len(self.dot_sent), 1)
        self.timestamp += 5
        self.dot_status_by_event[REPLY_EVENT] = 204
        self.dot.dispatch()
        self.assertEqual(len(self.dot_sent), 2)
        self.assertEqual(self.dot_sent[0], self.dot_sent[1])

        # Second request whose dot_outbox expires while REPLY_EVENT is offline still stays readable via get_result.
        self.dot_status_by_event[REPLY_EVENT] = 410
        req2 = identifier()
        self.tool("send_request", to="muse", request_id=req2, text="离线期间的委托")
        self.muse.dispatch()
        self.http(
            "POST", "/v2/requests",
            {"request_id": identifier(), "to": "dot", "reply_to": req2, "text": "晚点查也能看到"},
            role="muse",
        )
        self.dot.dispatch()  # receives 410 -> revokes REPLY_EVENT and leaves outbox queued
        self.assertTrue(self.dot.health()["events"][EVENT]["subscribed"])
        self.assertFalse(self.dot.health()["events"][REPLY_EVENT]["subscribed"])

        self.timestamp += DOT_REPLY_DELIVERY_SECONDS + 10
        with self.assertLogs("gb_muse.router", level="WARNING") as logs:
            self.router.maintenance()
        self.assertTrue(any("dot_outbox_expired" in line for line in logs.output))
        self.assertEqual(self.tool("get_result", request_id=req2), {
            "request_id": req2, "state": "answered", "reply": "晚点查也能看到", "kind": "answer",
        })

    def test_dot_receives_terminal_failure_and_expiry_notifications_across_all_paths(self):
        self.subscribe(EVENT)
        self.subscribe(REPLY_EVENT)

        # 1. Grok CLI permanent failure
        self.grok_deliver = lambda _c, _t, _m: ("failed", None, "SendGrokBotUserMessage refused")
        r_grok_fail = identifier()
        self.tool("send_request", to="grok", request_id=r_grok_fail, text="会失败的 Grok 委托")
        self.grok_cli.dispatch()
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_grok_fail,
            "target": "grok",
            "state": "delivery_failed",
            "error": "grok_cli_delivery_failed",
        })

        # 2. Grok CLI unknown reconciliation timeout -> grok_delivery_unknown
        self.grok_deliver = lambda _c, _t, _m: ("unknown", None, "send_timeout")
        r_grok_unk = identifier()
        self.tool("send_request", to="grok", request_id=r_grok_unk, text="超时未知的 Grok 委托")
        self.grok_cli.dispatch()
        self.timestamp += self.router.delivery_seconds + 5
        self.router.maintenance()
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_grok_unk,
            "target": "grok",
            "state": "delivery_failed",
            "error": "grok_delivery_unknown",
        })

        # 3. Muse permanent delivery failure
        self.muse_deliver = lambda _s, _sid, _m: ("failed", None, "http_400")
        r_muse_fail = identifier()
        self.tool("send_request", to="muse", request_id=r_muse_fail, text="会失败的 Muse 委托")
        self.muse.dispatch()
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_muse_fail,
            "target": "muse",
            "state": "delivery_failed",
            "error": "muse_delivery_failed",
        })

        # 4. Muse queued request expiry (offline past delivery_seconds)
        self.muse_deliver = lambda _s, _sid, _m: ("offline", None, "not_connected")
        r_muse_exp = identifier()
        self.tool("send_request", to="muse", request_id=r_muse_exp, text="离线到期的 Muse 委托")
        self.timestamp += self.router.delivery_seconds + 5
        self.router.maintenance()
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_muse_exp,
            "target": "muse",
            "state": "expired",
            "error": "delivery_expired",
        })

        # 5. Grok target change & Muse session rebind notify Dot of failed queued requests
        r_rebind_grok = identifier()
        r_rebind_muse = identifier()
        self.tool("send_request", to="grok", request_id=r_rebind_grok, text="换靶前的 Grok 委托")
        self.tool("send_request", to="muse", request_id=r_rebind_muse, text="换侧聊前的 Muse 委托")
        self.open_bridge(
            muse_enabled=True,
            grok_cli_enabled=True,
            grok_target="11111111-1111-1111-1111-111111111111",
            muse_session="22222222-2222-2222-2222-222222222222",
        )
        self.subscribe(REPLY_EVENT)
        before = len(self.dot_sent)
        self.dot.dispatch()
        self.dot.dispatch()
        rebind_events = {item[3]["data"]["request_id"]: item[3]["data"] for item in self.dot_sent[before:]}
        self.assertEqual(rebind_events[r_rebind_grok], {
            "request_id": r_rebind_grok, "target": "grok",
            "state": "delivery_failed", "error": "target_changed",
        })
        self.assertEqual(rebind_events[r_rebind_muse], {
            "request_id": r_rebind_muse, "target": "muse",
            "state": "delivery_failed", "error": "session_id_changed",
        })

        # 6. Degraded Webhook rejection notifies Dot via sync_grok_dot_replies
        self.open_bridge(muse_enabled=False, grok_cli_enabled=False)
        self.subscribe(REPLY_EVENT)
        r_webhook_rej = identifier()
        self.tool("send_request", to="grok", request_id=r_webhook_rej, text="Webhook 会拒绝")
        self.router.dispatch_grok()
        wake = self.ledger.next_wake()
        self.ledger.wake_outcome(wake["id"], "rejected")
        self.assertEqual(self.router.sync_grok_dot_replies(), 1)
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_webhook_rej, "target": "grok",
            "state": "delivery_failed", "error": "webhook_rejected",
        })

    def test_upgrading_legacy_routes_db_does_not_replay_historical_dot_replies(self):
        import sqlite3

        legacy_routes = self.directory / "legacy-upgrade.routes"
        legacy_ledger = Ledger(
            self.directory / "legacy-upgrade.sqlite3",
            self.configuration["chat"],
            self.configuration["bot"],
            now=self.now,
        )
        grok_id = identifier()
        legacy_ledger.submit(grok_id, "old dot question", None)
        wake = legacy_ledger.next_wake()
        legacy_ledger.wake_outcome(wake["id"], "accepted")
        legacy_ledger.pull(wake["id"], wake["secret"], self.owner, identifier(), 4)
        legacy_ledger.answer(wake["id"], wake["secret"], self.owner, identifier(), grok_id, "answer", "old answer", None)

        old_req = identifier()
        with sqlite3.connect(legacy_routes) as db:
            db.execute("""CREATE TABLE route_requests (
                id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL,
                text TEXT NOT NULL, reply_to TEXT, state TEXT NOT NULL DEFAULT 'queued',
                reply TEXT, kind TEXT, error TEXT, grok_id TEXT UNIQUE, reply_token TEXT,
                dot_context TEXT, attempts INTEGER NOT NULL DEFAULT 0,
                created REAL NOT NULL, next_attempt REAL NOT NULL, deadline REAL NOT NULL,
                delivered_at REAL, muse_push INTEGER NOT NULL DEFAULT 0,
                reply_request_id TEXT, muse_reply_queued INTEGER NOT NULL DEFAULT 0,
                grok_push INTEGER NOT NULL DEFAULT 0, grok_reply_queued INTEGER NOT NULL DEFAULT 0,
                grok_cli_delivery INTEGER NOT NULL DEFAULT 0, grok_target TEXT
            )""")
            db.execute("""INSERT INTO route_requests
                (id, source, target, text, state, grok_id, created, next_attempt, deadline)
                VALUES (?, 'dot', 'grok', 'old dot question', 'forwarded', ?, ?, ?, ?)""",
                (old_req, grok_id, self.timestamp - 3600, self.timestamp, self.timestamp - 1800))

        upgraded = Router(legacy_routes, legacy_ledger, lambda: None, now=self.now)
        self.assertEqual(upgraded.sync_grok_dot_replies(), 0)
        self.assertIsNone(upgraded.claim_dot_reply())

    def test_sync_grok_dot_replies_degraded_edge_matrix_toctou_and_ack_reconcile(self):
        self.open_bridge(muse_enabled=False, grok_cli_enabled=False)
        self.subscribe(EVENT)
        self.subscribe(REPLY_EVENT)

        def submit_and_handoff(text):
            req_id = identifier()
            self.tool("send_request", to="grok", request_id=req_id, text=text)
            self.router.dispatch_grok()
            with closing(self.router.connect()) as db:
                grok_id = db.execute("SELECT grok_id FROM route_requests WHERE id=?", (req_id,)).fetchone()["grok_id"]
            return req_id, grok_id

        # 1. wait_end='work_unknown' -> delivery_failed/work_unknown
        r_work_unk, g_work_unk = submit_and_handoff("work_unknown 场景")
        with self.ledger.transaction() as db:
            db.execute("UPDATE requests SET wait_end='work_unknown' WHERE id=?", (g_work_unk,))
        self.assertEqual(self.router.sync_grok_dot_replies(grok_id=g_work_unk), 1)
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_work_unk, "target": "grok",
            "state": "delivery_failed", "error": "work_unknown",
        })

        # 2. wait_end='idle_no_reply' -> expired/idle_no_reply
        r_idle, g_idle = submit_and_handoff("idle_no_reply 场景")
        with self.ledger.transaction() as db:
            db.execute("UPDATE requests SET wait_end='idle_no_reply' WHERE id=?", (g_idle,))
        self.assertEqual(self.router.sync_grok_dot_replies(grok_id=g_idle), 1)
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_idle, "target": "grok",
            "state": "expired", "error": "idle_no_reply",
        })

        # 3. sending/unknown past grok.delivery_seconds with accepted=None -> delivery_failed/delivery_unknown
        for phase in ("sending", "unknown"):
            with self.subTest(phase=phase):
                r_unk, g_unk = submit_and_handoff(f"{phase} 超时未知")
                with self.ledger.transaction() as db:
                    wake_id = db.execute("SELECT wake FROM requests WHERE id=?", (g_unk,)).fetchone()["wake"]
                    db.execute("UPDATE runs SET phase=? WHERE id=?", (phase, wake_id))
                    db.execute("UPDATE requests SET submitted=?, accepted=NULL WHERE id=?",
                               (self.timestamp - self.ledger.delivery_seconds - 5, g_unk))
                self.assertEqual(self.router.sync_grok_dot_replies(grok_id=g_unk), 1)
                self.dot.dispatch()
                self.assertEqual(self.dot_sent[-1][3]["data"], {
                    "request_id": r_unk, "target": "grok",
                    "state": "delivery_failed", "error": "delivery_unknown",
                })
                with self.ledger.transaction() as db:
                    db.execute("UPDATE runs SET phase='released' WHERE id=?", (wake_id,))

        # 4. released without claim: accepted=None -> expired/delivery_expired; accepted!=None -> delivery_failed/work_ended_no_reply
        r_rel_no_acc, g_rel_no_acc = submit_and_handoff("released 未接受")
        with self.ledger.transaction() as db:
            wake_id = db.execute("SELECT wake FROM requests WHERE id=?", (g_rel_no_acc,)).fetchone()["wake"]
            db.execute("UPDATE runs SET phase='released' WHERE id=?", (wake_id,))
            db.execute("UPDATE requests SET accepted=NULL, claim=NULL WHERE id=?", (g_rel_no_acc,))
        self.assertEqual(self.router.sync_grok_dot_replies(grok_id=g_rel_no_acc), 1)
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_rel_no_acc, "target": "grok",
            "state": "expired", "error": "delivery_expired",
        })

        r_rel_acc_noclaim, g_rel_acc_noclaim = submit_and_handoff("released 已接受未领取")
        with self.ledger.transaction() as db:
            wake_id = db.execute("SELECT wake FROM requests WHERE id=?", (g_rel_acc_noclaim,)).fetchone()["wake"]
            db.execute("UPDATE runs SET phase='released' WHERE id=?", (wake_id,))
            db.execute("UPDATE requests SET accepted=?, claim=NULL WHERE id=?", (self.timestamp, g_rel_acc_noclaim))
        self.assertEqual(self.router.sync_grok_dot_replies(grok_id=g_rel_acc_noclaim), 1)
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_rel_acc_noclaim, "target": "grok",
            "state": "delivery_failed", "error": "work_ended_no_reply",
        })

        # 5. released WITH claim stays open before effective_deadline, then -> delivery_failed/work_ended_no_reply
        r_rel_claimed, g_rel_claimed = submit_and_handoff("released 已领取")
        with self.ledger.transaction() as db:
            wake_id = db.execute("SELECT wake FROM requests WHERE id=?", (g_rel_claimed,)).fetchone()["wake"]
            db.execute("UPDATE runs SET phase='released' WHERE id=?", (wake_id,))
            db.execute("UPDATE requests SET accepted=?, claim='op1' WHERE id=?", (self.timestamp, g_rel_claimed))
        self.assertEqual(self.router.sync_grok_dot_replies(grok_id=g_rel_claimed), 0)
        self.timestamp += 2 * self.router.delivery_seconds + self.router.reply_seconds + 5
        self.assertEqual(self.router.sync_grok_dot_replies(grok_id=g_rel_claimed), 1)
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_rel_claimed, "target": "grok",
            "state": "delivery_failed", "error": "work_ended_no_reply",
        })

        # 6. Late reply (saved >= effective_deadline) writes state='expired', error='reply_expired'
        #    in both route_requests and dot_outbox.
        r_late, g_late = submit_and_handoff("晚到答复超时")
        with closing(self.router.connect()) as db:
            late_deadline = db.execute("SELECT deadline FROM route_requests WHERE id=?", (r_late,)).fetchone()["deadline"]
        with self.ledger.transaction() as db:
            wake_id = db.execute("SELECT wake FROM requests WHERE id=?", (g_late,)).fetchone()["wake"]
            db.execute("UPDATE runs SET phase='active', owner=? WHERE id=?", (self.owner, wake_id))
            db.execute("UPDATE requests SET accepted=?, claim='op2' WHERE id=?", (self.timestamp, g_late))
            db.execute("INSERT INTO results (id, request, kind, body, saved, reuses) VALUES (?,?,?,?,?,NULL)",
                       (identifier(), g_late, "answer", "太晚了", late_deadline + 1))
        self.assertEqual(self.router.sync_grok_dot_replies(grok_id=g_late), 1)
        with closing(self.router.connect()) as db:
            req_row = db.execute("SELECT state, error FROM route_requests WHERE id=?", (r_late,)).fetchone()
        self.assertEqual((req_row["state"], req_row["error"]), ("expired", "reply_expired"))
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_late, "target": "grok",
            "state": "expired", "error": "reply_expired",
        })
        self.assertNotIn("reply", self.dot_sent[-1][3]["data"])

        # 7. TOCTOU protection: re-reading inside BEGIN IMMEDIATE avoids falsely expiring a handoff
        #    whose deadline was extended by dispatch_grok() during peek().
        r_toctou = identifier()
        self.tool("send_request", to="grok", request_id=r_toctou, text="并发 handoff 扩展")
        with closing(self.router.connect()) as db, db:
            g_toctou = db.execute("SELECT grok_id FROM route_requests WHERE id=?", (r_toctou,)).fetchone()["grok_id"]
            db.execute("UPDATE route_requests SET state='handoff', deadline=? WHERE id=?",
                       (self.timestamp - 1, r_toctou))
        self.ledger.submit(g_toctou, "并发 handoff 扩展", None)
        orig_peek = self.ledger.peek

        def peek_while_dispatch_extends(gid):
            res = orig_peek(gid)
            if gid == g_toctou:
                with closing(self.router.connect()) as db, db:
                    db.execute("UPDATE route_requests SET state='forwarded', deadline=? WHERE id=?",
                               (self.timestamp + 1000, r_toctou))
            return res

        with patch.object(self.ledger, "peek", side_effect=peek_while_dispatch_extends):
            self.assertEqual(self.router.sync_grok_dot_replies(grok_id=g_toctou), 0)
        with closing(self.router.connect()) as db:
            still_fwd = db.execute("SELECT state, dot_reply_queued FROM route_requests WHERE id=?",
                                   (r_toctou,)).fetchone()
        self.assertEqual((still_fwd["state"], still_fwd["dot_reply_queued"]), ("forwarded", 0))

        # 8. grok.acknowledge failure on first delivery is reconciled by _reconcile_dot_grok_acks().
        r_ack, g_ack = submit_and_handoff("ACK 补偿验证")
        res_id = identifier()
        with self.ledger.transaction() as db:
            wake_id = db.execute("SELECT wake FROM requests WHERE id=?", (g_ack,)).fetchone()["wake"]
            db.execute("UPDATE runs SET phase='active', owner=? WHERE id=?", (self.owner, wake_id))
            db.execute("UPDATE requests SET accepted=?, claim='op3' WHERE id=?", (self.timestamp, g_ack))
            db.execute("INSERT INTO results (id, request, kind, body, saved, reuses) VALUES (?,?,?,?,?,NULL)",
                       (res_id, g_ack, "answer", "待补偿 ACK", self.timestamp + 1))
        self.assertEqual(self.router.sync_grok_dot_replies(grok_id=g_ack), 1)
        with patch.object(self.ledger, "acknowledge", side_effect=sqlite3.OperationalError("busy")):
            with self.assertLogs("gb_muse.router", level="WARNING"):
                self.dot.dispatch()
        with closing(self.router.connect()) as db:
            box = db.execute("SELECT delivery_state, grok_acked FROM dot_outbox WHERE request_id=?",
                             (r_ack,)).fetchone()
        self.assertEqual((box["delivery_state"], box["grok_acked"]), ("delivered", 0))
        with self.ledger.transaction(write=False) as db:
            leg = db.execute("SELECT delivered, delivered_kind FROM requests WHERE id=?", (g_ack,)).fetchone()
        self.assertIsNone(leg["delivered"])

        # Subsequent periodic sync_grok_dot_replies() triggers _reconcile_dot_grok_acks().
        self.router.sync_grok_dot_replies()
        with closing(self.router.connect()) as db:
            box2 = db.execute("SELECT delivery_state, grok_acked FROM dot_outbox WHERE request_id=?",
                              (r_ack,)).fetchone()
        self.assertEqual((box2["delivery_state"], box2["grok_acked"]), ("delivered", 1))
        with self.ledger.transaction(write=False) as db:
            leg2 = db.execute("SELECT delivered, delivered_kind FROM requests WHERE id=?", (g_ack,)).fetchone()
        self.assertIsNotNone(leg2["delivered"])
        self.assertEqual(leg2["delivered_kind"], "dot_event")

    def test_dot_reply_delivery_accepted_past_deadline_and_retry_exhaustion(self):
        self.open_bridge(muse_enabled=False, grok_cli_enabled=False)
        self.subscribe(EVENT)
        self.subscribe(REPLY_EVENT)

        # 1. accepted crossing dot_outbox deadline still marks delivered and completes cross-ledger ACK.
        req_edge = identifier()
        self.tool("send_request", to="grok", request_id=req_edge, text="压线 2xx 回包")
        self.router.dispatch_grok()
        wake = self.ledger.next_wake()
        self.ledger.wake_outcome(wake["id"], "accepted")
        pulled = self.ledger.pull(wake["id"], wake["secret"], self.owner, identifier(), 4)
        legacy_id = pulled["messages"][0]["request_id"]
        self.ledger.answer(wake["id"], wake["secret"], self.owner, identifier(), legacy_id, "answer", "压线答复", None)
        self.assertEqual(self.router.sync_grok_dot_replies(grok_id=legacy_id), 1)

        job = self.router.claim_dot_reply()
        self.assertEqual(job["request_id"], req_edge)
        self.timestamp += DOT_REPLY_DELIVERY_SECONDS + 10
        self.router.dot_reply_delivery(req_edge, "accepted")
        with closing(self.router.connect()) as db:
            box = db.execute("SELECT delivery_state, delivered_at, grok_acked FROM dot_outbox WHERE request_id=?",
                             (req_edge,)).fetchone()
        self.assertEqual(box["delivery_state"], "delivered")
        self.assertIsNotNone(box["delivered_at"])
        self.assertEqual(box["grok_acked"], 1)
        with self.ledger.transaction(write=False) as db:
            leg = db.execute("SELECT delivered, delivered_kind FROM requests WHERE id=?", (legacy_id,)).fetchone()
        self.assertIsNotNone(leg["delivered"])
        self.assertEqual(leg["delivered_kind"], "dot_event")

        # 2. Exhausting DOT_REPLY_MAX_ATTEMPTS retries transitions dot_outbox to failed,
        #    while get_result still returns the saved answer as fallback.
        req_retry = identifier()
        self.tool("send_request", to="grok", request_id=req_retry, text="重试耗尽回包")
        self.router.dispatch_grok()
        pulled2 = self.ledger.pull(wake["id"], wake["secret"], self.owner, identifier(), 4)
        legacy_id2 = pulled2["messages"][0]["request_id"]
        self.ledger.answer(wake["id"], wake["secret"], self.owner, identifier(), legacy_id2, "answer", "兜底可读答复", None)
        self.assertEqual(self.router.sync_grok_dot_replies(grok_id=legacy_id2), 1)

        for attempt in range(1, DOT_REPLY_MAX_ATTEMPTS + 1):
            claimed = self.router.claim_dot_reply()
            self.assertIsNotNone(claimed, f"expected claim on attempt {attempt}")
            self.assertEqual(claimed["attempts"], attempt)
            self.router.dot_reply_delivery(req_retry, "retry")
            with closing(self.router.connect()) as db:
                state = db.execute("SELECT delivery_state FROM dot_outbox WHERE request_id=?",
                                   (req_retry,)).fetchone()["delivery_state"]
            if attempt < DOT_REPLY_MAX_ATTEMPTS:
                self.assertEqual(state, "queued")
                self.timestamp += 65
            else:
                self.assertEqual(state, "failed")
        self.assertIsNone(self.router.claim_dot_reply())
        self.assertEqual(self.tool("get_result", request_id=req_retry)["reply"], "兜底可读答复")

    def test_migration_atomicity_cli_disable_for_dot_expired_after_send_and_muse_error_redaction(self):
        # 1. Atomic migration: route_binding_mismatch aborts BEFORE adding dot_reply_queued;
        #    reopening with the correct binding still backfills historical forwarded Dot requests.
        mig_routes = self.directory / "atomic-mig.routes"
        mig_ledger = Ledger(
            self.directory / "atomic-mig.sqlite3",
            self.configuration["chat"],
            self.configuration["bot"],
            now=self.now,
        )
        grok_id = identifier()
        mig_ledger.submit(grok_id, "historical dot q", None)
        wake = mig_ledger.next_wake()
        mig_ledger.wake_outcome(wake["id"], "accepted")
        mig_ledger.pull(wake["id"], wake["secret"], self.owner, identifier(), 4)
        mig_ledger.answer(wake["id"], wake["secret"], self.owner, identifier(), grok_id, "answer", "historical a", None)

        correct_binding = [self.configuration["chat"], self.configuration["bot"], "a" * 64]
        wrong_binding = [self.configuration["chat"], "wrong-bot", "a" * 64]
        with sqlite3.connect(mig_routes) as db:
            db.execute("CREATE TABLE route_binding (slot INTEGER PRIMARY KEY CHECK (slot = 1), name TEXT NOT NULL)")
            db.execute("INSERT INTO route_binding VALUES (1, ?)", (json.dumps(correct_binding),))
            db.execute("""CREATE TABLE route_requests (
                id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL,
                text TEXT NOT NULL, reply_to TEXT, state TEXT NOT NULL DEFAULT 'queued',
                reply TEXT, kind TEXT, error TEXT, grok_id TEXT UNIQUE, reply_token TEXT,
                dot_context TEXT, attempts INTEGER NOT NULL DEFAULT 0,
                created REAL NOT NULL, next_attempt REAL NOT NULL, deadline REAL NOT NULL,
                delivered_at REAL, muse_push INTEGER NOT NULL DEFAULT 0,
                reply_request_id TEXT, muse_reply_queued INTEGER NOT NULL DEFAULT 0,
                grok_push INTEGER NOT NULL DEFAULT 0, grok_reply_queued INTEGER NOT NULL DEFAULT 0,
                grok_cli_delivery INTEGER NOT NULL DEFAULT 0, grok_target TEXT
            )""")
            db.execute("""INSERT INTO route_requests
                (id, source, target, text, state, grok_id, created, next_attempt, deadline)
                VALUES (?, 'dot', 'grok', 'historical dot q', 'forwarded', ?, ?, ?, ?)""",
                (identifier(), grok_id, self.timestamp - 3600, self.timestamp, self.timestamp - 1800))

        with self.assertRaises(Rejected) as rejected:
            Router(mig_routes, mig_ledger, lambda: None, now=self.now, binding=wrong_binding)
        self.assertEqual(rejected.exception.code, "route_binding_mismatch")
        with sqlite3.connect(mig_routes) as db:
            cols = {row[1] for row in db.execute("PRAGMA table_info(route_requests)")}
        self.assertNotIn("dot_reply_queued", cols)

        upgraded = Router(mig_routes, mig_ledger, lambda: None, now=self.now, binding=correct_binding)
        self.assertEqual(upgraded.sync_grok_dot_replies(), 0)
        self.assertIsNone(upgraded.claim_dot_reply())

        # 2. Disabling grok_cli handles Dot requests cleanly:
        #    - fresh unattempted hands off to legacy Webhook without failure notice;
        #    - expired unattempted notifies Dot with expired/delivery_expired;
        #    - attempted (sending/uncertain) notifies Dot with delivery_failed/grok_cli_disabled.
        self.subscribe(EVENT)
        self.subscribe(REPLY_EVENT)
        r_fresh = identifier()
        r_exp = identifier()
        r_att = identifier()
        self.tool("send_request", to="grok", request_id=r_fresh, text="关闭前未发新单")
        self.tool("send_request", to="grok", request_id=r_exp, text="关闭前未发过期单")
        self.tool("send_request", to="grok", request_id=r_att, text="关闭前已发在途单")
        with closing(self.router.connect()) as db, db:
            db.execute("UPDATE route_requests SET deadline=? WHERE id=?", (self.timestamp - 1, r_exp))
            db.execute("UPDATE grok_outbox SET deadline=? WHERE request_id=?", (self.timestamp - 1, r_exp))
            db.execute("UPDATE route_requests SET attempts=1 WHERE id=?", (r_att,))
            db.execute("UPDATE grok_outbox SET state='uncertain', attempts=1 WHERE request_id=?", (r_att,))

        self.open_bridge(muse_enabled=True, grok_cli_enabled=False)
        self.subscribe(REPLY_EVENT)
        self.router.dispatch_grok()
        handed_wake = self.ledger.next_wake()
        self.assertIsNotNone(handed_wake)
        self.assertEqual(handed_wake["body"], "关闭前未发新单")

        before = len(self.dot_sent)
        self.dot.dispatch()
        self.dot.dispatch()
        self.dot.dispatch()
        disabled_events = {item[3]["data"]["request_id"]: item[3]["data"] for item in self.dot_sent[before:]}
        self.assertNotIn(r_fresh, disabled_events)
        self.assertEqual(disabled_events[r_exp], {
            "request_id": r_exp, "target": "grok", "state": "expired", "error": "delivery_expired",
        })
        self.assertEqual(disabled_events[r_att], {
            "request_id": r_att, "target": "grok", "state": "delivery_failed", "error": "grok_cli_disabled",
        })

        # 3. delivery_expired_after_send (both via grok_cli_delivery and grok_cli_reconcile) notifies Dot.
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True)
        self.subscribe(REPLY_EVENT)
        r_late_send = identifier()
        self.tool("send_request", to="grok", request_id=r_late_send, text="超租约才确认送达")
        claimed_send = self.router.claim_grok_cli(target=self.grok_target)
        self.timestamp += self.router.delivery_seconds + 120
        out, err = self.router.grok_cli_delivery(claimed_send["id"], "accepted", message_id="t_after_send")
        self.assertEqual((out, err), ("failed", "delivery_expired_after_send"))
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_late_send, "target": "grok",
            "state": "delivery_failed", "error": "grok_delivery_unknown",
        })

        r_late_rec = identifier()
        self.tool("send_request", to="grok", request_id=r_late_rec, text="超期核对命中通知 Dot")
        claimed_rec_send = self.router.claim_grok_cli(target=self.grok_target)
        self.router.grok_cli_delivery(claimed_rec_send["id"], "unknown", error="send_timeout")
        self.timestamp += 10
        claimed_rec = self.router.claim_grok_cli_reconcile(target=self.grok_target)
        self.timestamp += self.router.delivery_seconds + 10
        rec_out, rec_err = self.router.grok_cli_reconcile(claimed_rec["id"], "found", message_id="t_after_rec")
        self.assertEqual((rec_out, rec_err), ("failed", "delivery_expired_after_send"))
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_late_rec, "target": "grok",
            "state": "delivery_failed", "error": "grok_delivery_unknown",
        })

        # 4. muse_delivery() past deadline sends fixed enum codes to Dot and never leaks raw socket errors.
        raw_secret_err = "unix:/run/musegadget/musegadget.sock ECONNREFUSED internal_secret_detail"
        r_muse_exp = identifier()
        self.tool("send_request", to="muse", request_id=r_muse_exp, text="Muse 超时脱敏")
        m_job1 = self.router.claim_muse()
        self.timestamp += self.router.delivery_seconds + 5
        self.router.muse_delivery(m_job1["id"], "offline", error=raw_secret_err)
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_muse_exp, "target": "muse",
            "state": "expired", "error": "delivery_expired",
        })
        self.assertNotIn("internal_secret_detail", json.dumps(self.dot_sent[-1][3]))

        r_muse_perm = identifier()
        self.tool("send_request", to="muse", request_id=r_muse_perm, text="Muse 超期永久失败")
        m_job2 = self.router.claim_muse()
        self.timestamp += self.router.delivery_seconds + 5
        self.router.muse_delivery(m_job2["id"], "failed", error=raw_secret_err)
        with closing(self.router.connect()) as db:
            m_row = db.execute("SELECT state, error FROM route_requests WHERE id=?", (r_muse_perm,)).fetchone()
        self.assertEqual((m_row["state"], m_row["error"]), ("delivery_failed", "muse_delivery_failed"))
        self.dot.dispatch()
        self.assertEqual(self.dot_sent[-1][3]["data"], {
            "request_id": r_muse_perm, "target": "muse",
            "state": "delivery_failed", "error": "muse_delivery_failed",
        })
        self.assertNotIn("internal_secret_detail", json.dumps(self.dot_sent[-1][3]))

    def test_route_worker_dot_logs_reply_subscription_and_submit_reply_rejects_answered_event_id(self):
        self.subscribe(EVENT)

        # 1. route_worker("dot") independently logs dot_reply_subscription_unavailable -> available.
        mono = [100.0]
        ticks = [0]

        def fake_wait(_target, _timeout):
            ticks[0] += 1
            if ticks[0] == 1:
                self.subscribe(REPLY_EVENT)
                mono[0] += 6.0
            else:
                self.bridge.stop.set()
            return False

        with patch("gb_muse.server.time.monotonic", side_effect=lambda: mono[0]), \
             patch.object(self.bridge, "wait_worker", side_effect=fake_wait):
            with self.assertLogs("gb_muse", level="INFO") as logs:
                self.bridge.route_worker("dot")
        joined = "\n".join(logs.output)
        self.assertIn("dot_subscription_available", joined)
        self.assertIn("dot_reply_subscription_unavailable", joined)
        self.assertIn("dot_reply_subscription_available", joined)
        self.assertEqual(sum("dot_subscription_available" in line for line in logs.output), 1)

        # 2. Misusing bridge.request.answered's request_id in submit_reply returns invalid_reply_authorization.
        req = identifier()
        self.tool("send_request", to="grok", request_id=req, text="确认误调 submit_reply 被拒")
        self.assertTrue(self.grok_cli.dispatch())
        self.http(
            "POST", "/v2/requests",
            {"request_id": identifier(), "to": "dot", "reply_to": req, "text": "已完成"},
            role="grok",
        )
        self.dot.dispatch()
        answered_id = self.dot_sent[-1][3]["data"]["request_id"]
        self.assertEqual(answered_id, req)

        misuse = self.mcp("tools/call", {
            "name": "submit_reply",
            "arguments": {"request_id": answered_id, "reply_token": identifier(), "reply": "误回确认"},
        })["result"]
        self.assertTrue(misuse["isError"])
        self.assertEqual(misuse["structuredContent"], {"error": "invalid_reply_authorization"})

    def test_inflight_muse_dot_and_reply_leases_survive_deadline_maintenance_and_recover_on_restart(self):
        self.subscribe(EVENT)
        self.subscribe(REPLY_EVENT)

        # 1. Muse request claimed near deadline settles as delivered past deadline within lease,
        #    and maintenance() does not expire or queue premature notices while in sending lease.
        r_muse = identifier()
        self.http("POST", "/v2/requests", {"request_id": r_muse, "to": "muse", "text": "Muse临界在途"}, role="grok")
        self.timestamp += self.router.delivery_seconds - 5
        m_job = self.router.claim_muse(session_id=self.muse_session)
        self.assertEqual(m_job["state"], "sending")
        self.timestamp += 10  # 5s past deadline, within 75s sending lease
        self.router.maintenance()
        self.assertEqual(self.router.result("grok", r_muse)["state"], "queued")
        with closing(self.router.connect_ro()) as db:
            self.assertEqual(
                db.execute("SELECT state FROM muse_outbox WHERE id=?", (m_job["id"],)).fetchone()["state"],
                "sending",
            )
            self.assertEqual(
                db.execute("SELECT count(*) FROM grok_outbox WHERE request_id=? AND kind='notice'", (r_muse,)).fetchone()[0],
                0,
            )
        self.assertEqual(self.router.muse_delivery(m_job["id"], "accepted", message_id="m-lease-ok"), ("accepted", None))
        self.assertEqual(self.router.result("grok", r_muse)["state"], "delivered")
        status, saved = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "grok", "reply_to": r_muse, "text": "Muse临界答复",
        }, role="muse")
        self.assertEqual((status, saved["state"]), (200, "reply_saved"))
        self.assertTrue(self.grok_cli.dispatch())
        self.assertIn("Muse临界答复", self.grok_sent[-1][1])
        with closing(self.router.connect_ro()) as db:
            self.assertEqual(
                db.execute("SELECT state, reply FROM route_requests WHERE id=?", (r_muse,)).fetchone()[:],
                ("answered", "Muse临界答复"),
            )

        # 2. Inbound Muse reply while muse_outbox is still in active 'sending' lease past deadline
        #    converges muse_outbox to delivered. Also verify sending reply hides reply in projection.
        r_muse_in = identifier()
        self.http("POST", "/v2/requests", {"request_id": r_muse_in, "to": "muse", "text": "Muse未回执先答"}, role="grok")
        self.timestamp += self.router.delivery_seconds - 5
        m_job2 = self.router.claim_muse(session_id=self.muse_session)
        self.timestamp += 10
        status, saved2 = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "grok", "reply_to": r_muse_in, "text": "抢先回执答复",
        }, role="muse")
        self.assertEqual((status, saved2["state"]), (200, "reply_saved"))
        with closing(self.router.connect_ro()) as db:
            self.assertEqual(
                db.execute("SELECT state FROM muse_outbox WHERE id=?", (m_job2["id"],)).fetchone()["state"],
                "delivered",
            )

        # Verify _project_muse_push hides reply while muse_outbox reply is in 'sending'.
        self.assertTrue(self.grok_cli.dispatch())  # drain reply for r_muse_in
        r_m2g = identifier()
        self.http("POST", "/v2/requests", {"request_id": r_m2g, "to": "grok", "text": "隐藏sending回包"}, role="muse")
        self.assertTrue(self.grok_cli.dispatch())
        status, rep_saved = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "muse", "reply_to": r_m2g, "text": "给Muse的回包",
        }, role="grok")
        self.assertEqual((status, rep_saved["state"]), (200, "reply_saved"))
        reply_job = self.router.claim_muse(session_id=self.muse_session)
        self.assertEqual(reply_job["kind"], "reply")
        sending_view = self.router.result("muse", r_m2g)
        self.assertEqual(sending_view["muse_delivery"], "sending")
        self.assertNotIn("reply", sending_view)
        self.assertEqual(self.router.muse_delivery(reply_job["id"], "accepted", message_id="m-rep"), ("accepted", None))

        # 3. Dot request claimed near deadline settles within dot_inflight_until and accepts reply.
        r_dot = identifier()
        self.http("POST", "/v2/requests", {"request_id": r_dot, "to": "dot", "text": "Dot临界在途"}, role="muse")
        self.timestamp += self.router.delivery_seconds - 5
        d_job = self.router.claim_dot()
        self.timestamp += 10  # 5s past deadline, within 30s dot_inflight_until
        self.router.maintenance()
        self.assertEqual(self.router.result("muse", r_dot)["state"], "queued")
        with closing(self.router.connect_ro()) as db:
            self.assertEqual(
                db.execute("SELECT count(*) FROM muse_outbox WHERE request_id=? AND kind='notice'", (r_dot,)).fetchone()[0],
                0,
            )
        self.router.dot_delivery(r_dot, "accepted")
        with closing(self.router.connect_ro()) as db:
            d_row = db.execute("SELECT state, dot_inflight_until FROM route_requests WHERE id=?", (r_dot,)).fetchone()
        self.assertEqual((d_row["state"], d_row["dot_inflight_until"]), ("delivered", None))
        self.router.answer_dot(r_dot, d_job["reply_token"], "Dot临界答复")
        self.assertTrue(self.muse.dispatch())
        self.assertIn("Dot临界答复", self.muse_sent[-1][1])
        with closing(self.router.connect_ro()) as db:
            self.assertEqual(
                db.execute("SELECT state, reply FROM route_requests WHERE id=?", (r_dot,)).fetchone()[:],
                ("answered", "Dot临界答复"),
            )

        # 4. dot_outbox in 'sending' survives maintenance past deadline and settles on accepted.
        r_d2g = identifier()
        self.tool("send_request", to="grok", request_id=r_d2g, text="Dot回复在途保护")
        self.assertTrue(self.grok_cli.dispatch())
        self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "dot", "reply_to": r_d2g, "text": "Dot在途回包",
        }, role="grok")
        self.timestamp += DOT_REPLY_DELIVERY_SECONDS - 5
        dr_job = self.router.claim_dot_reply()
        self.assertEqual(dr_job["delivery_state"], "sending")
        self.timestamp += 10  # 5s past dot_outbox deadline, within 30s sending lease
        self.router.maintenance()
        with closing(self.router.connect_ro()) as db:
            self.assertEqual(
                db.execute("SELECT delivery_state FROM dot_outbox WHERE request_id=?", (r_d2g,)).fetchone()["delivery_state"],
                "sending",
            )
        self.router.dot_reply_delivery(r_d2g, "accepted")
        with closing(self.router.connect_ro()) as db:
            self.assertEqual(
                db.execute("SELECT delivery_state FROM dot_outbox WHERE request_id=?", (r_d2g,)).fetchone()["delivery_state"],
                "delivered",
            )

        # 5. Startup recovery resets residual sending rows and dot_inflight_until.
        r_crash_muse = identifier()
        r_crash_dot = identifier()
        self.http("POST", "/v2/requests", {"request_id": r_crash_muse, "to": "muse", "text": "重启恢复Muse"}, role="grok")
        self.http("POST", "/v2/requests", {"request_id": r_crash_dot, "to": "dot", "text": "重启恢复Dot"}, role="grok")
        crash_m = self.router.claim_muse(session_id=self.muse_session)
        self.router.claim_dot()
        self.open_bridge(muse_enabled=True, grok_cli_enabled=True)
        with closing(self.router.connect_ro()) as db:
            self.assertEqual(
                db.execute("SELECT state FROM muse_outbox WHERE id=?", (crash_m["id"],)).fetchone()["state"],
                "queued",
            )
            self.assertIsNone(
                db.execute("SELECT dot_inflight_until FROM route_requests WHERE id=?", (r_crash_dot,)).fetchone()["dot_inflight_until"]
            )

    def test_idle_router_cli_and_muse_claims_avoid_write_locks_and_worker_uses_probe_if_due(self):
        # 1. Idle claim_muse / claim_grok_cli / claim_grok_cli_reconcile never open write connections.
        with patch.object(self.router, "connect", side_effect=AssertionError("unexpected write connect")):
            self.assertIsNone(self.router.claim_muse(session_id=self.muse_session))
            self.assertIsNone(self.router.claim_grok_cli(target=self.grok_target))
            self.assertIsNone(self.router.claim_grok_cli_reconcile(target=self.grok_target))

        # 2. route_worker("grok_cli") uses probe_if_due() and drains multiple backlog items in one pass.
        for i in range(3):
            self.http("POST", "/v2/requests", {"request_id": identifier(), "to": "grok", "text": f"积压{i}"}, role="muse")

        wait_calls = []

        def stop_on_wait(_target, _timeout):
            wait_calls.append(_target)
            self.bridge.stop.set()
            return True

        with patch.object(self.grok_cli, "probe_if_due", wraps=self.grok_cli.probe_if_due) as probe_due, \
             patch.object(self.grok_cli, "probe_status", wraps=self.grok_cli.probe_status) as probe_force, \
             patch.object(self.bridge, "wait_worker", side_effect=stop_on_wait):
            self.bridge.route_worker("grok_cli")
        self.assertEqual(len(self.grok_sent), 3)
        self.assertEqual(wait_calls, ["grok_cli"])
        self.assertEqual(probe_due.call_count, 1)
        # Successful dispatches touched live probe cache, so probe_if_due skips redundant force probe.
        self.assertEqual(probe_force.call_count, 0)


if __name__ == "__main__":
    unittest.main()
