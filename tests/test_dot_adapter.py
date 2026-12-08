import base64
from contextlib import closing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from gb_muse.dot_adapter import DotAdapter, EVENT, MODERN_VERSION, REPLY_EVENT
from gb_muse.dot_events import CallbackError
from gb_muse.ledger import Rejected


class DotAdapterTests(unittest.TestCase):
    callback_url = "https://connectors.api.openai.com/events"
    alternate_url = "https://connectors.api.openai.com/renewed/events"
    key = "m" * 32
    request_id = "a" * 32
    followup_id = "b" * 32
    reply_token = "c" * 32
    signing_secret = b"s" * 32

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "dot.sqlite"
        self.now = 1_760_000_000
        self.router = Mock()
        self.router.claim_dot.return_value = None
        self.router.claim_dot_reply.return_value = None
        self.deliver = Mock(side_effect=self.accept_callback)
        self.adapter = DotAdapter(self.router, self.path, self.key, deliver=self.deliver,
                                  now=lambda: self.now)

    @staticmethod
    def accept_callback(_url, _secret, _subscription_id, _event_id, body):
        if body.get("type") == "verification":
            return 200, {"challenge": body["challenge"]}
        return 204, None

    def rpc(self, method, params=None, *, adapter=None, version=None):
        request = {"jsonrpc": "2.0", "id": 42, "method": method}
        if params is not None:
            request["params"] = params
        return (adapter or self.adapter).rpc(request, protocol_version=version)

    def subscription(self, url=None, *, name=EVENT, secret=None, **extra):
        signing_secret = secret or self.signing_secret
        return {
            "name": name,
            "arguments": {},
            "delivery": {
                "mode": "webhook",
                "url": url or self.callback_url,
                "secret": "whsec_" + base64.b64encode(signing_secret).decode("ascii"),
            },
            **extra,
        }

    def test_discovery_advertises_event_and_three_tools(self):
        init = self.rpc("initialize", {"protocolVersion": "2025-06-18"})["result"]
        self.assertEqual(init["protocolVersion"], "2025-06-18")
        self.assertIn("events", init["capabilities"])
        modern = self.rpc("server/discover", version=MODERN_VERSION)["result"]
        self.assertEqual(modern["supportedVersions"], [MODERN_VERSION])
        self.assertEqual(modern["resultType"], "complete")
        self.assertEqual(modern["cacheScope"], "private")
        tools = self.rpc("tools/list")["result"]["tools"]
        self.assertEqual({tool["name"] for tool in tools}, {"send_request", "get_result", "submit_reply"})
        events = {item["name"]: item for item in self.rpc("events/list")["result"]["events"]}
        self.assertEqual(set(events), {EVENT, REPLY_EVENT})
        self.assertIn("reply_to", events[EVENT]["payloadSchema"]["required"])
        self.assertNotIn("previous", events[EVENT]["payloadSchema"]["required"])
        reply_schema = events[REPLY_EVENT]["payloadSchema"]
        self.assertEqual(set(reply_schema["required"]), {"request_id", "target", "state"})
        self.assertNotIn("reply_token", reply_schema["properties"])
        self.assertIsNone(self.adapter.rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_refresh_reverifies_and_survives_restart(self):
        first = self.rpc("events/subscribe", self.subscription(ttlMs=60_000))["result"]
        self.assertRegex(self.deliver.call_args.args[3], r"^msg_verification_[0-9a-f]{32}$")
        self.assertTrue(self.adapter.health()["subscribed"])
        self.assertEqual(first["refreshBefore"], self.adapter.health()["expires_at"])

        self.now += 30
        new_secret = b"r" * 32
        restarted = DotAdapter(self.router, self.path, self.key, deliver=self.deliver,
                               now=lambda: self.now)
        second = self.rpc("events/subscribe", self.subscription(secret=new_secret, ttlMs=60_000),
                          adapter=restarted)["result"]
        self.assertEqual(first["id"], second["id"])
        self.assertNotEqual(first["refreshBefore"], second["refreshBefore"])
        self.assertEqual(self.deliver.call_args.args[1], new_secret)
        self.now += 31
        self.assertTrue(restarted.health()["subscribed"])
        self.now += 29
        self.assertFalse(restarted.health()["subscribed"])

    def test_stale_replacement_and_key_rotation_are_scoped(self):
        original = self.subscription(ttlMs=1000)
        first = self.rpc("events/subscribe", original)["result"]
        alternate = self.subscription(self.alternate_url, ttlMs=1000)
        rejected = self.rpc("events/subscribe", alternate)
        self.assertEqual(rejected["error"]["message"], "dot_already_subscribed")
        self.deliver.assert_called_once()
        self.now += 1
        second = self.rpc("events/subscribe", alternate)["result"]
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(self.deliver.call_args.args[0], self.alternate_url)
        self.assertEqual(self.rpc("events/unsubscribe", original)["result"], {})
        self.assertTrue(self.adapter.health()["subscribed"])

        rotated = DotAdapter(self.router, self.path, "k" * 32, deliver=self.deliver,
                             now=lambda: self.now)
        self.assertEqual(rotated.health(), {
            "subscribed": False,
            "expires_at": None,
            "events": {
                EVENT: {"subscribed": False, "expires_at": None},
                REPLY_EVENT: {"subscribed": False, "expires_at": None},
            },
        })
        self.assertIn("result", self.rpc("events/subscribe", original, adapter=rotated))
        self.assertFalse(self.adapter.health()["subscribed"])
        self.assertTrue(rotated.health()["subscribed"])

    def test_non_openai_callback_is_rejected_before_challenge(self):
        for url in ("https://example.com/events", "https://connectors.api.openai.com.example.com/events"):
            with self.subTest(url=url):
                result = self.rpc("events/subscribe", self.subscription(url))
                self.assertEqual(result["error"]["message"], "invalid_callback")
        self.deliver.assert_not_called()
        self.assertIsNone(self.adapter.subscription())

    def test_preexisting_non_openai_subscription_cannot_deliver_or_block_replacement(self):
        self.rpc("events/subscribe", self.subscription())
        with closing(self.adapter.connect()) as db, db:
            db.execute("UPDATE dot_subscription SET url=? WHERE event=?", ("https://example.com/events", EVENT))
        self.deliver.reset_mock()

        self.assertFalse(self.adapter.health()["subscribed"])
        self.adapter.dispatch()
        self.router.claim_dot.assert_not_called()
        self.deliver.assert_not_called()
        self.assertIn("result", self.rpc("events/subscribe", self.subscription(self.alternate_url)))

    def test_failed_verification_does_not_displace_current_subscription(self):
        self.rpc("events/subscribe", self.subscription())
        previous = self.adapter.health()
        self.deliver.side_effect = CallbackError("timeout")
        error = self.rpc("events/subscribe", self.subscription(secret=b"r" * 32))["error"]
        self.assertEqual((error["code"], error["data"]["reason"]), (-32015, "timeout"))
        self.assertEqual(self.adapter.health(), previous)
        self.deliver.side_effect = lambda *_: (200, {"challenge": "wrong"})
        error = self.rpc("events/subscribe", self.subscription(secret=b"n" * 32))["error"]
        self.assertEqual((error["code"], error["data"]["reason"]), (-32015, "challenge_failed"))
        self.assertEqual(self.adapter.health(), previous)

    def test_unsubscribe_cancels_first_verification_and_refresh(self):
        params = self.subscription()

        def revoke_before_echo(*args):
            # A separately opened adapter observes the persistent intent too.
            restarted = DotAdapter(self.router, self.path, self.key, deliver=self.deliver,
                                   now=lambda: self.now)
            revoked = self.rpc("events/unsubscribe", params, adapter=restarted)
            self.assertEqual(revoked["result"], {})
            return self.accept_callback(*args)

        for already_subscribed in (False, True):
            with self.subTest(already_subscribed=already_subscribed):
                self.deliver.side_effect = self.accept_callback
                if already_subscribed:
                    self.assertIn("result", self.rpc("events/subscribe", params))
                self.deliver.side_effect = revoke_before_echo
                response = self.rpc("events/subscribe", params)
                self.assertEqual(response["error"]["message"], "dot_subscription_changed")
                self.assertFalse(self.adapter.health()["subscribed"])

        self.deliver.side_effect = self.accept_callback
        self.assertIn("result", self.rpc("events/subscribe", params))
        self.assertTrue(self.adapter.health()["subscribed"])

    def test_tools_route_requests_in_the_dot_scope_and_preserve_followup(self):
        self.router.submit.return_value = {"state": "queued"}
        send = {"to": "grok", "request_id": self.request_id, "text": "中文", "reply_to": self.followup_id}
        response = self.rpc("tools/call", {"name": "send_request", "arguments": send})["result"]
        self.assertEqual(response["structuredContent"], {"state": "queued"})
        self.router.submit.assert_called_once_with("dot", "grok", self.request_id, "中文", self.followup_id)

        self.router.result.return_value = {"state": "answered", "reply": "结果"}
        read = {"request_id": self.request_id, "wait_seconds": 3}
        response = self.rpc("tools/call", {"name": "get_result", "arguments": read})["result"]
        self.assertEqual(response["structuredContent"], self.router.result.return_value)
        self.router.result.assert_called_once_with("dot", self.request_id, wait_seconds=3)

        self.router.answer_dot.side_effect = Rejected("invalid_reply_authorization", 403)
        answer = {"request_id": self.request_id, "reply_token": self.reply_token, "reply": "回复"}
        response = self.rpc("tools/call", {"name": "submit_reply", "arguments": answer})["result"]
        self.assertTrue(response["isError"])
        self.assertEqual(response["structuredContent"], {"error": "invalid_reply_authorization"})
        self.router.answer_dot.assert_called_once_with(self.request_id, self.reply_token, "回复")

    def test_retry_preserves_event_id_and_payload(self):
        self.rpc("events/subscribe", self.subscription())
        job = {
            "request_id": self.request_id, "source": "muse", "text": "关联问题",
            "reply_to": self.followup_id, "reply_token": self.reply_token, "created": self.now,
            "previous": {"text": "原问题", "reply": "原答复"},
        }
        self.router.claim_dot.return_value = job
        self.deliver.reset_mock()
        self.deliver.side_effect = [(503, None), (204, None)]
        self.adapter.dispatch()
        self.now += 4
        self.adapter.dispatch()

        first, second = self.deliver.call_args_list
        self.assertEqual(first, second)
        event = first.args[-1]
        self.assertEqual(event["eventId"], self.request_id)
        self.assertEqual(event["data"]["reply_to"], self.followup_id)
        self.assertEqual(event["data"]["previous"], job["previous"])
        self.assertNotIn("created", event["data"])
        self.assertEqual([call.args for call in self.router.dot_delivery.call_args_list],
                         [(self.request_id, "retry"), (self.request_id, "accepted")])

    def test_gone_callback_deactivates_subscription_without_failing_job(self):
        self.rpc("events/subscribe", self.subscription())
        self.router.claim_dot.return_value = {
            "request_id": self.request_id, "source": "muse", "text": "消息",
            "reply_to": None, "reply_token": self.reply_token, "created": self.now,
        }
        self.deliver.side_effect = lambda *_: (410, None)
        self.adapter.dispatch()
        self.router.dot_delivery.assert_called_once_with(self.request_id, "offline")
        self.assertFalse(self.adapter.health()["subscribed"])
        self.adapter.dispatch()
        self.router.claim_dot.assert_called_once()

    def test_subscription_lost_during_claim_leaves_job_offline(self):
        params = self.subscription()
        self.rpc("events/subscribe", params)
        self.deliver.reset_mock()

        def claim_and_revoke():
            self.rpc("events/unsubscribe", params)
            return {"request_id": self.request_id}

        self.router.claim_dot.side_effect = claim_and_revoke
        self.adapter.dispatch()
        self.deliver.assert_not_called()
        self.router.dot_delivery.assert_called_once_with(self.request_id, "offline")

    def test_old_signature_rejection_after_renewal_requeues_same_event(self):
        self.rpc("events/subscribe", self.subscription())
        self.router.claim_dot.return_value = {
            "request_id": self.request_id, "source": "muse", "text": "消息",
            "reply_to": None, "reply_token": self.reply_token, "created": self.now,
        }
        new_secret = b"r" * 32

        def renew_while_delivering(*args):
            if args[-1].get("type") == "verification":
                return self.accept_callback(*args)
            renewed = self.rpc("events/subscribe", self.subscription(secret=new_secret))
            self.assertIn("result", renewed)
            return 403, None

        self.deliver.reset_mock()
        self.deliver.side_effect = renew_while_delivering
        self.adapter.dispatch()
        self.router.dot_delivery.assert_called_once_with(self.request_id, "offline")
        first = self.deliver.call_args_list[0].args
        self.assertEqual(first[1], self.signing_secret)

        self.deliver.side_effect = self.accept_callback
        self.adapter.dispatch()
        second = self.deliver.call_args.args
        self.assertEqual(second[1], new_secret)
        self.assertEqual(first[2:], second[2:])
        self.assertEqual(self.router.dot_delivery.call_args.args, (self.request_id, "accepted"))

    def test_rejected_callback_with_same_revision_still_fails_job(self):
        self.rpc("events/subscribe", self.subscription())
        self.router.claim_dot.return_value = {
            "request_id": self.request_id, "source": "muse", "text": "消息",
            "reply_to": None, "reply_token": self.reply_token, "created": self.now,
        }
        self.deliver.side_effect = lambda *_: (401, None)
        self.adapter.dispatch()

        self.router.dot_delivery.assert_called_once_with(self.request_id, "failed")
        self.assertTrue(self.adapter.health()["subscribed"])

    def test_legacy_single_slot_subscription_migrates_in_place(self):
        import hashlib
        import sqlite3

        legacy_path = self.path.with_name("legacy-dot.sqlite")
        owner = hashlib.sha256(self.key.encode("ascii")).hexdigest()
        with closing(sqlite3.connect(legacy_path)) as db, db:
            db.executescript("""
                CREATE TABLE dot_subscription (
                    slot INTEGER PRIMARY KEY CHECK (slot = 1),
                    owner TEXT NOT NULL, id TEXT NOT NULL, url TEXT NOT NULL, secret BLOB NOT NULL,
                    expires REAL NOT NULL, revision TEXT NOT NULL
                );
                CREATE TABLE dot_subscription_intent (
                    slot INTEGER PRIMARY KEY CHECK (slot = 1),
                    owner TEXT NOT NULL, id TEXT NOT NULL, revision TEXT NOT NULL
                );
            """)
            db.execute(
                "INSERT INTO dot_subscription VALUES (1, ?, ?, ?, ?, ?, ?)",
                (owner, "legacy-sub-id", self.callback_url, self.signing_secret, self.now + 300, "legacy-rev"),
            )

        migrated = DotAdapter(self.router, legacy_path, self.key, deliver=self.deliver, now=lambda: self.now)
        health = migrated.health()
        self.assertTrue(health["subscribed"])
        self.assertTrue(health["events"][EVENT]["subscribed"])
        self.assertFalse(health["events"][REPLY_EVENT]["subscribed"])
        self.assertEqual(migrated.subscription(EVENT)["id"], "legacy-sub-id")

        reply_sub = self.rpc("events/subscribe", self.subscription(name=REPLY_EVENT), adapter=migrated)
        self.assertIn("result", reply_sub)
        self.assertTrue(migrated.health()["events"][EVENT]["subscribed"])
        self.assertTrue(migrated.health()["events"][REPLY_EVENT]["subscribed"])

    def test_independent_created_and_answered_subscriptions_and_reply_delivery(self):
        created_sub = self.rpc("events/subscribe", self.subscription(name=EVENT))["result"]
        reply_sub = self.rpc("events/subscribe", self.subscription(name=REPLY_EVENT))["result"]
        self.assertNotEqual(created_sub["id"], reply_sub["id"])
        health = self.adapter.health()
        self.assertTrue(health["subscribed"])
        self.assertTrue(health["events"][EVENT]["subscribed"])
        self.assertTrue(health["events"][REPLY_EVENT]["subscribed"])

        reply_job = {
            "request_id": self.request_id,
            "target": "grok",
            "state": "answered",
            "reply": "审计已完成",
            "reply_kind": "answer",
            "error": None,
            "created": self.now,
        }
        self.router.claim_dot_reply.return_value = reply_job
        self.deliver.reset_mock()
        self.deliver.side_effect = [(503, None), (204, None)]
        self.adapter.dispatch()
        self.now += 4
        self.adapter.dispatch()

        first, second = self.deliver.call_args_list
        self.assertEqual(first, second)
        self.assertEqual(first.args[2], reply_sub["id"])
        self.assertEqual(first.args[3], "ans_" + self.request_id)
        body = first.args[-1]
        self.assertEqual(body["name"], REPLY_EVENT)
        self.assertEqual(body["eventId"], "ans_" + self.request_id)
        self.assertEqual(body["data"], {
            "request_id": self.request_id,
            "target": "grok",
            "state": "answered",
            "reply": "审计已完成",
            "kind": "answer",
        })
        self.assertEqual(
            [call.args for call in self.router.dot_reply_delivery.call_args_list],
            [(self.request_id, "retry"), (self.request_id, "accepted")],
        )

        # 410 on reply callback only clears REPLY_EVENT and keeps EVENT intact.
        self.router.dot_reply_delivery.reset_mock()
        self.deliver.side_effect = lambda *_: (410, None)
        self.adapter.dispatch()
        self.router.dot_reply_delivery.assert_called_once_with(self.request_id, "offline")
        self.assertTrue(self.adapter.health()["events"][EVENT]["subscribed"])
        self.assertFalse(self.adapter.health()["events"][REPLY_EVENT]["subscribed"])
        self.router.claim_dot_reply.reset_mock()
        self.adapter.dispatch()
        self.router.claim_dot_reply.assert_not_called()

        # Re-subscribe reply event and deliver a terminal error notification.
        self.deliver.side_effect = self.accept_callback
        self.assertIn("result", self.rpc("events/subscribe", self.subscription(name=REPLY_EVENT)))
        self.router.claim_dot_reply.return_value = {
            "request_id": self.followup_id,
            "target": "muse",
            "state": "delivery_failed",
            "reply": None,
            "reply_kind": None,
            "error": "muse_delivery_failed",
            "created": self.now,
        }
        self.deliver.reset_mock()
        self.adapter.dispatch()
        err_body = self.deliver.call_args.args[-1]
        self.assertEqual(err_body["data"], {
            "request_id": self.followup_id,
            "target": "muse",
            "state": "delivery_failed",
            "error": "muse_delivery_failed",
        })
        self.assertNotIn("reply", err_body["data"])
        self.assertNotIn("reply_token", err_body["data"])

        # Unsubscribing EVENT leaves REPLY_EVENT active.
        self.assertEqual(self.rpc("events/unsubscribe", self.subscription(name=EVENT))["result"], {})
        self.assertFalse(self.adapter.health()["events"][EVENT]["subscribed"])
        self.assertTrue(self.adapter.health()["events"][REPLY_EVENT]["subscribed"])

    def test_reply_event_auth_error_distinguishes_rotation_from_permanent_failure(self):
        events = {item["name"]: item for item in self.rpc("events/list")["result"]["events"]}
        self.assertIn("send_request", events[REPLY_EVENT]["description"])
        self.assertIn("submit_reply", events[REPLY_EVENT]["description"])

        self.rpc("events/subscribe", self.subscription(name=REPLY_EVENT))
        reply_job = {
            "request_id": self.request_id,
            "target": "grok",
            "state": "answered",
            "reply": "密钥轮换期间的回包",
            "reply_kind": "answer",
            "error": None,
            "created": self.now,
        }
        self.router.claim_dot_reply.return_value = reply_job
        new_secret = b"n" * 32

        def renew_reply_while_delivering(*args):
            if args[-1].get("type") == "verification":
                return self.accept_callback(*args)
            renewed = self.rpc("events/subscribe", self.subscription(name=REPLY_EVENT, secret=new_secret))
            self.assertIn("result", renewed)
            return 403, None

        self.deliver.reset_mock()
        self.deliver.side_effect = renew_reply_while_delivering
        self.adapter.dispatch()
        self.router.dot_reply_delivery.assert_called_once_with(self.request_id, "offline")
        first_call = self.deliver.call_args_list[0].args
        self.assertEqual(first_call[1], self.signing_secret)

        # Retrying uses the rotated secret and delivers the exact same event payload.
        self.router.dot_reply_delivery.reset_mock()
        self.deliver.side_effect = self.accept_callback
        self.adapter.dispatch()
        second_call = self.deliver.call_args.args
        self.assertEqual(second_call[1], new_secret)
        self.assertEqual(first_call[2:], second_call[2:])
        self.router.dot_reply_delivery.assert_called_once_with(self.request_id, "accepted")

        # 401/403 without secret rotation fails permanently while keeping REPLY_EVENT subscribed.
        self.router.dot_reply_delivery.reset_mock()
        self.deliver.side_effect = lambda *_: (401, None)
        self.adapter.dispatch()
        self.router.dot_reply_delivery.assert_called_once_with(self.request_id, "failed")
        self.assertTrue(self.adapter.health()["events"][REPLY_EVENT]["subscribed"])

        # dispatch_one_reply reads .dot SQLite at most twice on the happy path (pre-claim + post-claim).
        self.deliver.side_effect = self.accept_callback
        orig_sub = self.adapter.subscription
        sub_calls = []
        self.adapter.subscription = lambda ev=EVENT: (sub_calls.append(ev), orig_sub(ev))[1]
        try:
            self.assertTrue(self.adapter.dispatch_one_reply())
        finally:
            self.adapter.subscription = orig_sub
        self.assertEqual(len(sub_calls), 2)

    def test_sqlite_wal_mode_and_dispatch_boolean_return(self):
        with closing(self.adapter.connect()) as db:
            mode = db.execute("PRAGMA journal_mode").fetchone()[0]
            busy_timeout = db.execute("PRAGMA busy_timeout").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")
        self.assertEqual(busy_timeout, 5000)

        # Unsubscribed or empty queue returns False.
        self.assertFalse(self.adapter.dispatch())
        self.rpc("events/subscribe", self.subscription(name=EVENT))
        self.rpc("events/subscribe", self.subscription(name=REPLY_EVENT))
        self.assertFalse(self.adapter.dispatch())

        # Busy dispatch_lock returns False without claiming.
        self.router.claim_dot.reset_mock()
        self.router.claim_dot_reply.reset_mock()
        self.assertTrue(self.adapter.dispatch_lock.acquire(blocking=False))
        try:
            self.assertFalse(self.adapter.dispatch())
        finally:
            self.adapter.dispatch_lock.release()
        self.router.claim_dot.assert_not_called()
        self.router.claim_dot_reply.assert_not_called()

        # Delivering a request event returns True, then False once drained.
        self.router.claim_dot.side_effect = [{
            "request_id": self.request_id, "source": "muse", "text": "单测消息",
            "reply_to": None, "reply_token": self.reply_token, "created": self.now,
        }, None]
        self.assertTrue(self.adapter.dispatch())
        self.assertFalse(self.adapter.dispatch())

        # Delivering a reply event returns True, then False once drained.
        self.router.claim_dot.side_effect = None
        self.router.claim_dot.return_value = None
        self.router.claim_dot_reply.side_effect = [{
            "request_id": self.followup_id, "target": "grok", "state": "answered",
            "reply": "已回复", "reply_kind": "answer", "error": None, "created": self.now,
        }, None]
        self.assertTrue(self.adapter.dispatch())
        self.assertFalse(self.adapter.dispatch())
