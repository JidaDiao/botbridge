from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from gb_muse import dashboard
from gb_muse.dot_adapter import DotAdapter
from gb_muse.ledger import Ledger
from gb_muse.router import Router


class RoutedDashboardTests(unittest.TestCase):
    now = 1_760_000_000.0
    mcp_key = "synthetic-mcp-key-" + "d" * 32
    chat = "synthetic-private-chat"
    bot = "synthetic-private-bot"
    callback = "https://connectors.api.openai.com/private-callback"
    secret = b"synthetic-signing-secret"
    body = "synthetic-private-body"

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.database = Path(temporary.name) / "bridge data.sqlite3"
        self.routes = Path(f"{self.database}.routes")
        self.dot = Path(f"{self.database}.dot")
        self.ledger = Ledger(self.database, self.chat, self.bot)
        self.owner = hashlib.sha256(self.mcp_key.encode("ascii")).hexdigest()

    def create_router(self):
        return Router(self.routes, self.ledger, lambda: None, binding=(self.chat, self.bot, self.owner))

    def create_dot(self, expires=None, owner=None, url=None):
        adapter = DotAdapter(None, self.dot, self.mcp_key)
        if expires is not None:
            with closing(adapter.connect()) as db, db:
                db.execute("INSERT INTO dot_subscription VALUES (1,?,?,?,?,?,?)",
                           (owner or self.owner, "synthetic-private-id", url or self.callback, self.secret, expires,
                            "synthetic-private-revision"))

    def snapshot(self):
        with patch.object(dashboard.time, "time", return_value=self.now):
            return dashboard.snapshot(database=self.database, metadata={"errors": {}, "service": None})

    def test_legacy_ledger_does_not_create_optional_stores(self):
        data = self.snapshot()
        self.assertIsNone(data["routing"])
        self.assertEqual(data["ledger"]["counts"], {})
        self.assertEqual(data["errors"], {})
        self.assertFalse(self.routes.exists())
        self.assertFalse(self.dot.exists())

    def test_only_pending_nonexpired_items_contribute_to_queue_age(self):
        router = self.create_router()
        self.create_dot(self.now + 60)
        cases = (
            ("dot", "queued", 31.5, 1),
            ("dot", "queued", 8, 2),
            ("dot", "queued", 60, 0),
            ("dot", "delivered", 70, 1),
            ("grok", "handoff", 12, 1),
            ("grok", "forwarded", 80, 1),
            ("other", "queued", 90, 1),
        )
        with closing(router.connect()) as db, db:
            db.executemany("""INSERT INTO route_requests (id,source,target,text,state,created,next_attempt,deadline)
                VALUES (?,'muse',?,?,?,?,?,?)""",
                [(f"{index:032x}", target, self.body, state, self.now - age, self.now, self.now + lifetime)
                 for index, (target, state, age, lifetime) in enumerate(cases)])
        data = self.snapshot()["routing"]
        self.assertEqual(data, {
            "queues": {
                "dot": {"queued": 2, "oldest_seconds": 31},
                "grok": {"queued": 1, "oldest_seconds": 12},
            },
            "dot": {"subscribed": True,
                    "expires_at": datetime.fromtimestamp(self.now + 60, timezone.utc).isoformat()},
        })
        serialized = json.dumps(data)
        for private in (self.chat, self.bot, self.owner, self.mcp_key, self.callback, self.secret.decode(),
                        self.body, "synthetic-private-id", "synthetic-private-revision"):
            self.assertNotIn(private, serialized)

    def test_subscription_expiry_and_binding_match_production_semantics(self):
        self.create_router()
        self.create_dot(self.now, owner="a" * 64)
        data = self.snapshot()["routing"]
        self.assertEqual(data["dot"], {"subscribed": False, "expires_at": None})
        self.assertEqual(data["queues"], {
            "dot": {"queued": 0, "oldest_seconds": None}, "grok": {"queued": 0, "oldest_seconds": None},
        })
        with closing(DotAdapter(None, self.dot, self.mcp_key).connect()) as db, db:
            db.execute("UPDATE dot_subscription SET owner=? WHERE slot=1", (self.owner,))
        self.assertEqual(self.snapshot()["routing"]["dot"], {
            "subscribed": False, "expires_at": datetime.fromtimestamp(self.now, timezone.utc).isoformat(),
        })

    def test_non_official_callback_is_not_subscribed(self):
        self.create_router()
        self.create_dot(self.now + 60, url="https://example.invalid/private-callback")
        dot = self.snapshot()["routing"]["dot"]
        self.assertEqual(dot, {
            "subscribed": False,
            "expires_at": datetime.fromtimestamp(self.now + 60, timezone.utc).isoformat(),
        })
        self.assertNotIn("example.invalid", json.dumps(dot))

    def test_missing_or_unreadable_dot_preserves_queues_and_legacy_snapshot(self):
        self.create_router()
        data = self.snapshot()
        self.assertIsNone(data["routing"]["dot"])
        self.assertEqual(data["routing"]["queues"]["dot"], {"queued": 0, "oldest_seconds": None})
        self.assertFalse(self.dot.exists())

        invalid = b"not a SQLite database"
        self.dot.write_bytes(invalid)
        later = self.snapshot()
        self.assertEqual(later["routing"], data["routing"])
        self.assertEqual(later["ledger"], data["ledger"])
        self.assertEqual(later["errors"], {})
        self.assertEqual(self.dot.read_bytes(), invalid)

    def test_dot_with_an_unverified_binding_is_unknown(self):
        self.create_dot(self.now + 60)
        self.assertIsNone(self.snapshot()["routing"])
        self.assertFalse(self.routes.exists())
        with closing(DotAdapter(None, self.dot, self.mcp_key).connect()) as db, db:
            db.execute("DELETE FROM dot_subscription")
        self.assertEqual(self.snapshot()["routing"], {
            "queues": None, "dot": {"subscribed": False, "expires_at": None},
        })

    def test_history_marks_actual_dot_handoffs_without_changing_side_or_reply_rows(self):
        legacy_id = "1" * 32
        muse_route_id, dot_route_id = "2" * 32, "3" * 32
        self.ledger.submit(legacy_id, "Legacy Muse", None)
        router = self.create_router()
        router.submit("muse", "grok", muse_route_id, "Routed Muse")
        router.submit("dot", "grok", dot_route_id, "Routed Dot")
        router.dispatch_grok()
        router.dispatch_grok()
        with closing(router.connect()) as db:
            routes = dict(db.execute("SELECT id, grok_id FROM route_requests"))
        dot_id = routes[dot_route_id]
        wake = self.ledger.next_wake()
        owner = "4" * 32
        self.ledger.wake_outcome(wake["id"], "accepted")
        self.ledger.pull(wake["id"], wake["secret"], owner, "5" * 32, 4)
        self.ledger.answer(wake["id"], wake["secret"], owner, "6" * 32, dot_id, "answer", "Grok reply", None)

        rows = {(row["side"], row["id"]): row for row in self.snapshot()["ledger"]["messages"]}
        self.assertEqual(rows[("muse", dot_id)]["source"], "dot")
        self.assertNotIn("source", rows[("muse", legacy_id)])
        self.assertNotIn("source", rows[("muse", routes[muse_route_id])])
        self.assertNotIn("source", rows[("grok", dot_id)])
        self.assertEqual(rows[("grok", dot_id)]["text"], "Grok reply")

    def test_foreign_or_unreadable_routes_cannot_change_legacy_sources(self):
        legacy_id = "1" * 32
        self.ledger.submit(legacy_id, "Legacy Muse", None)
        legacy = self.snapshot()["ledger"]
        self.assertFalse(self.routes.exists())
        router = self.create_router()
        with closing(router.connect()) as db, db:
            db.execute("""INSERT INTO route_requests
                (id,source,target,text,state,grok_id,created,next_attempt,deadline)
                VALUES (?,'dot','grok',?,'forwarded',?,?,?,?)""",
                ("2" * 32, self.body, legacy_id, self.now, self.now, self.now + 60))
        for chat, bot in (("other-chat", self.bot), (self.chat, "other-bot")):
            with closing(router.connect()) as db, db:
                db.execute("UPDATE route_binding SET name=? WHERE slot=1", (json.dumps([chat, bot, self.owner]),))
            self.assertEqual(self.snapshot()["ledger"], legacy)

        corrupt = b"not a SQLite database"
        self.routes.write_bytes(corrupt)
        self.assertEqual(self.snapshot()["ledger"], legacy)
        self.assertEqual(self.routes.read_bytes(), corrupt)

    def test_recent_routing_events_contain_only_names_and_timestamps(self):
        events = ("dot_subscription_available", "dot_subscription_unavailable", "route_expired")
        lines = "\n".join(json.dumps({"MESSAGE": f"WARNING {event} private={self.body}",
                                     "__REALTIME_TIMESTAMP": "2000000"}) for event in events)
        with patch.object(dashboard, "command", return_value=lines):
            self.assertEqual(dashboard.recent_events(), [{"at": 2.0, "kind": event} for event in events])


if __name__ == "__main__":
    unittest.main()
