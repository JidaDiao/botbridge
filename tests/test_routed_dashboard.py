from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from gb_muse import dashboard
from gb_muse.dot_adapter import DotAdapter, EVENT, REPLY_EVENT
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

    def create_dot(self, expires=None, owner=None, url=None, *, event=EVENT, reply_expires=None):
        adapter = DotAdapter(None, self.dot, self.mcp_key)
        with closing(adapter.connect()) as db, db:
            if expires is not None:
                db.execute(
                    "INSERT OR REPLACE INTO dot_subscription VALUES (?,?,?,?,?,?,?)",
                    (event, owner or self.owner, "synthetic-private-id", url or self.callback, self.secret, expires,
                     "synthetic-private-revision"),
                )
            if reply_expires is not None:
                db.execute(
                    "INSERT OR REPLACE INTO dot_subscription VALUES (?,?,?,?,?,?,?)",
                    (REPLY_EVENT, owner or self.owner, "synthetic-private-reply-id", url or self.callback,
                     self.secret, reply_expires, "synthetic-private-reply-revision"),
                )

    @staticmethod
    def dot_status(created_ok, created_exp=None, reply_ok=False, reply_exp=None):
        return {
            "subscribed": created_ok,
            "expires_at": created_exp,
            "events": {
                EVENT: {"subscribed": created_ok, "expires_at": created_exp},
                REPLY_EVENT: {"subscribed": reply_ok, "expires_at": reply_exp},
            },
        }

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
        created_iso = datetime.fromtimestamp(self.now + 60, timezone.utc).isoformat()
        self.assertEqual(data, {
            "queues": {
                "dot": {"queued": 2, "oldest_seconds": 31},
                "grok": {"queued": 1, "oldest_seconds": 12},
            },
            "dot": self.dot_status(True, created_iso),
        })
        serialized = json.dumps(data)
        for private in (self.chat, self.bot, self.owner, self.mcp_key, self.callback, self.secret.decode(),
                        self.body, "synthetic-private-id", "synthetic-private-revision"):
            self.assertNotIn(private, serialized)

    def test_subscription_expiry_and_binding_match_production_semantics(self):
        self.create_router()
        self.create_dot(self.now, owner="a" * 64)
        data = self.snapshot()["routing"]
        self.assertEqual(data["dot"], self.dot_status(False))
        self.assertEqual(data["queues"], {
            "dot": {"queued": 0, "oldest_seconds": None}, "grok": {"queued": 0, "oldest_seconds": None},
        })
        with closing(DotAdapter(None, self.dot, self.mcp_key).connect()) as db, db:
            db.execute("UPDATE dot_subscription SET owner=? WHERE event=?", (self.owner, EVENT))
        self.assertEqual(
            self.snapshot()["routing"]["dot"],
            self.dot_status(False, datetime.fromtimestamp(self.now, timezone.utc).isoformat()),
        )

    def test_non_official_callback_is_not_subscribed(self):
        self.create_router()
        self.create_dot(self.now + 60, url="https://example.invalid/private-callback")
        dot = self.snapshot()["routing"]["dot"]
        self.assertEqual(
            dot,
            self.dot_status(False, datetime.fromtimestamp(self.now + 60, timezone.utc).isoformat()),
        )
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
        # Even a lone REPLY_EVENT row in the new schema must stay unknown without a verified binding.
        with closing(DotAdapter(None, self.dot, self.mcp_key).connect()) as db, db:
            db.execute("DELETE FROM dot_subscription")
        self.create_dot(reply_expires=self.now + 60)
        self.assertIsNone(self.snapshot()["routing"])
        with closing(DotAdapter(None, self.dot, self.mcp_key).connect()) as db, db:
            db.execute("DELETE FROM dot_subscription")
        self.assertEqual(self.snapshot()["routing"], {
            "queues": None, "dot": self.dot_status(False, None, False, None),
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
        legacy_events = (
            "dot_subscription_available", "dot_subscription_unavailable", "route_expired",
            "muse_delivery_accepted", "muse_delivery_failed", "muse_outbox_expired",
            "muse_gadget_available", "muse_gadget_unavailable",
        )
        grok_cli_events = (
            "grok_cli_delivery_accepted", "grok_cli_delivery_failed", "grok_cli_delivery_uncertain",
            "grok_cli_reconciled", "grok_cli_outbox_expired",
            "grok_cli_available", "grok_cli_unavailable",
        )
        for batch in (legacy_events, grok_cli_events):
            lines = "\n".join(json.dumps({"MESSAGE": f"WARNING {event} private={self.body}",
                                         "__REALTIME_TIMESTAMP": "2000000"}) for event in batch)
            with patch.object(dashboard, "command", return_value=lines):
                self.assertEqual(dashboard.recent_events(), [{"at": 2.0, "kind": event} for event in batch])
        all_events = legacy_events + grok_cli_events
        all_lines = "\n".join(json.dumps({"MESSAGE": f"WARNING {event} private={self.body}",
                                         "__REALTIME_TIMESTAMP": "2000000"}) for event in all_events)
        with patch.object(dashboard, "command", return_value=all_lines):
            self.assertEqual(dashboard.recent_events(), [{"at": 2.0, "kind": event} for event in all_events[:10]])

    def test_muse_gadget_status_reports_socket_queue_and_errors_without_private_leaks(self):
        import socket as std_socket
        import threading

        router = Router(self.routes, self.ledger, lambda: None,
                        binding=(self.chat, self.bot, self.owner), now=lambda: self.now, muse_enabled=True)
        router.submit("grok", "muse", "a" * 32, self.body)
        job = router.claim_muse()
        router.muse_delivery(job["id"], "offline", error="not_connected")

        sock_path = self.database.parent / "muse.sock"
        ready = threading.Event()
        stop = threading.Event()

        def serve():
            with std_socket.socket(std_socket.AF_UNIX, std_socket.SOCK_STREAM) as srv:
                srv.bind(str(sock_path))
                srv.listen(4)
                srv.settimeout(0.2)
                ready.set()
                while not stop.is_set():
                    try:
                        conn, _ = srv.accept()
                    except TimeoutError:
                        continue
                    with conn:
                        req = json.loads(conn.makefile("rb").readline())
                        if req.get("op") == "muse_name":
                            conn.sendall(json.dumps({"ok": True, "muse_name": "测试Muse"}).encode() + b"\n")

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(2))
        try:
            with patch.object(dashboard.time, "time", return_value=self.now + 15):
                data = dashboard.snapshot(database=self.database, metadata={"errors": {}, "service": None},
                                          muse_socket=sock_path)["routing"]
        finally:
            stop.set()
            thread.join(timeout=2)

        self.assertEqual(data["muse_gadget"], {
            "connected": True,
            "muse_name": "测试Muse",
            "error": None,
            "queued": 1,
            "oldest_seconds": 15,
            "last_error": "not_connected",
            "last_error_at": self.now,
            "last_delivered_at": None,
        })
        serialized = json.dumps(data)
        self.assertNotIn(self.body, serialized)
        self.assertNotIn(str(sock_path), serialized)

    def test_muse_gadget_status_handles_permission_error_degraded_and_legacy_modes(self):
        # 1. Legacy-only deployment (no .routes file) must stay routing=None even if default socket exists.
        fake_sock = self.database.parent / "host-default.sock"
        fake_sock.write_text("", encoding="utf-8")
        with patch.object(dashboard, "DEFAULT_MUSE_SOCKET", fake_sock):
            legacy = dashboard.snapshot(database=self.database, metadata={"errors": {}, "service": None})
        self.assertIsNone(legacy["routing"])

        # 2. Degraded mode (muse_enabled=False) must not report Muse Gadget online even if socket exists
        #    and even if historical outbox rows exist.
        router_on = Router(self.routes, self.ledger, lambda: None,
                           binding=(self.chat, self.bot, self.owner), now=lambda: self.now, muse_enabled=True)
        router_on.submit("grok", "muse", "b" * 32, self.body)
        Router(self.routes, self.ledger, lambda: None,
               binding=(self.chat, self.bot, self.owner), now=lambda: self.now, muse_enabled=False)
        with patch.object(dashboard, "DEFAULT_MUSE_SOCKET", fake_sock):
            degraded = dashboard.snapshot(database=self.database, metadata={"errors": {}, "service": None})["routing"]
        self.assertNotIn("muse_gadget", degraded)

        # 3. PermissionError when stat'ing socket directory must not crash dashboard snapshot.
        Router(self.routes, self.ledger, lambda: None,
               binding=(self.chat, self.bot, self.owner), now=lambda: self.now, muse_enabled=True)
        with patch.object(Path, "exists", side_effect=PermissionError("denied")):
            res = dashboard.snapshot(database=self.database, metadata={"errors": {}, "service": None},
                                     muse_socket=fake_sock)["routing"]["muse_gadget"]
        self.assertEqual(res["connected"], False)
        self.assertEqual(res["error"], "PermissionError")

        # 4. Standalone script execution (as used by gb-muse-dashboard.service and --ssh) works with zero relative imports.
        import subprocess
        import sys
        import time
        self.create_dot(time.time() + 3600)
        raw = subprocess.check_output(
            [sys.executable, "-B", dashboard.__file__, "--database", str(self.database), "--snapshot"],
            text=True,
        )
        parsed = json.loads(raw)
        self.assertTrue(parsed["routing"]["dot"]["subscribed"])

    def test_grok_cli_status_reports_probe_queue_staleness_and_hides_when_disabled(self):
        secret_target = "private-target-uuid-do-not-leak"
        secret_cmd = "/home/private-user/.local/bin/gbot"
        router = Router(
            self.routes, self.ledger, lambda: None,
            binding=(self.chat, self.bot, self.owner), now=lambda: self.now,
            grok_cli_enabled=True, grok_cli_target=secret_target, grok_cli_command=secret_cmd,
        )
        router.record_grok_cli_probe(connected=True, bot_name="Botbridge", error=None)
        router.submit("muse", "grok", "a" * 32, self.body)
        router.submit("dot", "grok", "b" * 32, self.body)
        job = router.claim_grok_cli(target=secret_target)
        router.grok_cli_delivery(job["id"], "unknown", error="send_timeout")

        with patch.object(dashboard.time, "time", return_value=self.now + 20):
            data = dashboard.snapshot(
                database=self.database,
                metadata={"errors": {}, "service": {"state": "active", "pid": None}},
            )["routing"]

        self.assertEqual(data["queues"]["grok"], {"queued": 2, "oldest_seconds": 20})
        self.assertEqual(data["grok_cli"], {
            "connected": True,
            "bot_name": "Botbridge",
            "error": None,
            "queued": 1,
            "uncertain": 1,
            "oldest_seconds": 20,
            "last_error": "send_timeout",
            "last_error_at": self.now,
            "last_delivered_at": None,
            "probe_at": self.now,
        })
        serialized = json.dumps(data)
        for private in (self.body, secret_target, secret_cmd):
            self.assertNotIn(private, serialized)

        # Stale probe (>300s old) downgrades connected to False.
        with patch.object(dashboard.time, "time", return_value=self.now + 350):
            stale = dashboard.snapshot(
                database=self.database,
                metadata={"errors": {}, "service": {"state": "active", "pid": None}},
            )["routing"]["grok_cli"]
        self.assertEqual((stale["connected"], stale["error"]), (False, "probe_stale"))

        # Disabling grok_cli hides grok_cli from dashboard snapshot cleanly.
        Router(
            self.routes, self.ledger, lambda: None,
            binding=(self.chat, self.bot, self.owner), now=lambda: self.now,
            grok_cli_enabled=False,
        )
        degraded = self.snapshot()["routing"]
        self.assertNotIn("grok_cli", degraded)

    def test_dot_reply_subscription_outbox_legacy_table_and_answered_history(self):
        import sqlite3

        router = self.create_router()
        # 1. Legacy single-slot .dot table stays readable in dashboard.
        with closing(sqlite3.connect(self.dot)) as db, db:
            db.execute("""CREATE TABLE dot_subscription (
                slot INTEGER PRIMARY KEY CHECK (slot = 1),
                owner TEXT NOT NULL, id TEXT NOT NULL, url TEXT NOT NULL, secret BLOB NOT NULL,
                expires REAL NOT NULL, revision TEXT NOT NULL
            )""")
            db.execute(
                "INSERT INTO dot_subscription VALUES (1,?,?,?,?,?,?)",
                (self.owner, "legacy-id", self.callback, self.secret, self.now + 120, "legacy-rev"),
            )
        legacy_iso = datetime.fromtimestamp(self.now + 120, timezone.utc).isoformat()
        self.assertEqual(self.snapshot()["routing"]["dot"], self.dot_status(True, legacy_iso, False, None))

        # 2. Dual subscriptions + dot_outbox items appear in dot queue age and never leak replies.
        self.dot.unlink()
        self.create_dot(self.now + 120, reply_expires=self.now + 240)
        reply_iso = datetime.fromtimestamp(self.now + 240, timezone.utc).isoformat()
        dot_req = "9" * 32
        router.submit("dot", "grok", dot_req, "Routed Dot request")
        router.dispatch_grok()
        with closing(router.connect()) as db:
            grok_id = db.execute("SELECT grok_id FROM route_requests WHERE id=?", (dot_req,)).fetchone()["grok_id"]
        wake = self.ledger.next_wake()
        owner = "8" * 32
        self.ledger.wake_outcome(wake["id"], "accepted")
        self.ledger.pull(wake["id"], wake["secret"], owner, "7" * 32, 4)
        self.ledger.answer(wake["id"], wake["secret"], owner, "6" * 32, grok_id, "answer", self.body, None)
        self.assertEqual(router.sync_grok_dot_replies(grok_id=grok_id), 1)

        with patch.object(dashboard.time, "time", return_value=self.now + 15):
            snap = dashboard.snapshot(database=self.database, metadata={"errors": {}, "service": None})
        self.assertEqual(snap["routing"]["dot"], self.dot_status(True, legacy_iso, True, reply_iso))
        self.assertEqual(snap["routing"]["queues"]["dot"]["queued"], 1)
        self.assertNotIn(self.body, json.dumps(snap["routing"]))

        # Answered degraded Dot->Grok requests still keep source='dot' in history annotation.
        rows = {(row["side"], row["id"]): row for row in snap["ledger"]["messages"]}
        self.assertEqual(rows[("muse", grok_id)]["source"], "dot")

        # New Dot reply log events are recognized by recent_events().
        reply_events = (
            "dot_reply_subscription_available",
            "dot_reply_subscription_unavailable",
            "dot_outbox_expired",
        )
        lines = "\n".join(
            json.dumps({"MESSAGE": f"WARNING {ev} secret={self.body}", "__REALTIME_TIMESTAMP": "3000000"})
            for ev in reply_events
        )
        with patch.object(dashboard, "command", return_value=lines):
            self.assertEqual(dashboard.recent_events(), [{"at": 3.0, "kind": ev} for ev in reply_events])

        # Standalone script subprocess execution reflects dual subscriptions and dot_outbox queue.
        import subprocess
        import sys
        import time

        live_now = time.time()
        self.dot.unlink()
        self.create_dot(live_now + 3600, reply_expires=live_now + 7200)
        with closing(router.connect()) as db, db:
            db.execute("UPDATE dot_outbox SET deadline=?, created=?", (live_now + 3600, live_now - 10))
        raw = subprocess.check_output(
            [sys.executable, "-B", dashboard.__file__, "--database", str(self.database), "--snapshot"],
            text=True,
        )
        parsed = json.loads(raw)
        self.assertTrue(parsed["routing"]["dot"]["subscribed"])
        self.assertTrue(parsed["routing"]["dot"]["events"][EVENT]["subscribed"])
        self.assertTrue(parsed["routing"]["dot"]["events"][REPLY_EVENT]["subscribed"])
        self.assertEqual(parsed["routing"]["queues"]["dot"]["queued"], 1)
        self.assertNotIn(self.body, json.dumps(parsed["routing"]))

    def test_sending_lease_items_counted_in_muse_and_dot_outbox_queues(self):
        router = Router(
            self.routes, self.ledger, lambda: None,
            binding=(self.chat, self.bot, self.owner), now=lambda: self.now, muse_enabled=True,
        )
        # 1. Queue and claim a Muse request so muse_outbox is in state='sending'.
        m_req = "a" * 32
        router.submit("grok", "muse", m_req, self.body)
        m_job = router.claim_muse()
        self.assertEqual(m_job["state"], "sending")

        # 2. Queue and claim a Dot reply so dot_outbox is in delivery_state='sending'.
        d_req = "b" * 32
        with closing(router.connect()) as db, db:
            router._queue_dot_outbox(
                db, request_id=d_req, target="grok", state="answered",
                reply=self.body, reply_kind="answer", now=self.now,
            )
        d_job = router.claim_dot_reply()
        self.assertEqual(d_job["delivery_state"], "sending")

        # Both sending items count while within deadline and when past deadline within sending lease.
        with patch.object(dashboard.time, "time", return_value=self.now + 10):
            snap = dashboard.snapshot(database=self.database, metadata={"errors": {}, "service": None},
                                      muse_socket=self.database.parent / "missing.sock")["routing"]
        self.assertEqual(snap["queues"]["dot"]["queued"], 1)
        self.assertEqual(snap["muse_gadget"]["queued"], 1)

        with closing(router.connect()) as db, db:
            db.execute("UPDATE muse_outbox SET deadline=?, next_attempt=? WHERE id=?",
                       (self.now + 5, self.now + 40, m_job["id"]))
            db.execute("UPDATE dot_outbox SET deadline=?, next_attempt=? WHERE id=?",
                       (self.now + 5, self.now + 40, d_job["id"]))
        with patch.object(dashboard.time, "time", return_value=self.now + 20):
            snap_lease = dashboard.snapshot(database=self.database, metadata={"errors": {}, "service": None},
                                            muse_socket=self.database.parent / "missing.sock")["routing"]
        self.assertEqual(snap_lease["queues"]["dot"]["queued"], 1)
        self.assertEqual(snap_lease["muse_gadget"]["queued"], 1)

        # Once both deadline and next_attempt expire, neither counts as queued.
        with patch.object(dashboard.time, "time", return_value=self.now + 50):
            snap_expired = dashboard.snapshot(database=self.database, metadata={"errors": {}, "service": None},
                                              muse_socket=self.database.parent / "missing.sock")["routing"]
        self.assertEqual(snap_expired["queues"]["dot"]["queued"], 0)
        self.assertEqual(snap_expired["muse_gadget"]["queued"], 0)


if __name__ == "__main__":
    unittest.main()
