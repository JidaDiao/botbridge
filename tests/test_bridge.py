import concurrent.futures
import hashlib
from http.client import IncompleteRead
import json
import secrets
import socket
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from gb_muse.client import APIError, Journal, JournalTargetError, perform, post
from gb_muse.dashboard import ledger_status
from gb_muse.ledger import HELPER_IDLE_SECONDS, Ledger, Rejected
from gb_muse.server import Bridge, make_server


def key():
    return secrets.token_hex(16)


class TestBridge(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = 1000.0
        self.path = self.root / "bridge.sqlite3"
        self.db = self.open()
        self.owner = key()

    def open(self):
        return Ledger(self.path, "test-chat", "test-bot", now=lambda: self.now,
                      muse_session_id="native-muse-side-chat")

    def send(self, body, reply_to=None):
        req = key()
        self.db.submit(req, body, reply_to)
        return req

    def wake(self):
        run = self.db.next_wake()
        self.db.wake_outcome(run["id"], "accepted", "platform-run")
        return run

    def take(self, run, operation=None, owner=None, limit=4):
        return self.db.pull(run["id"], run["secret"], owner or self.owner, operation or key(), limit)

    def answer(self, run, req, body, result=None, kind="answer", reuses=None):
        return self.db.answer(run["id"], run["secret"], self.owner, result or key(), req, kind, body, reuses)

    def proof(self, run, **kwargs):
        return {"wake_id": run["id"], "platform_id": "platform-run",
                "observed_at": self.now, **kwargs}

    def test_four_concurrent_submissions_and_out_of_order_replies(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            requests = list(pool.map(lambda i: self.send(f"request {i}"), range(4)))
        run = self.wake()
        self.assertIsNone(self.db.next_wake())
        self.assertEqual(set(requests), {r["request_id"] for r in self.take(run)["messages"]})
        for req in reversed(requests):
            self.answer(run, req, "answer " + req)
        for req in requests:
            self.assertEqual(self.db.view(req)["text"], "answer " + req)
        fifth = self.send("follow-up")
        self.assertEqual(self.take(run)["messages"][0]["request_id"], fifth)
        self.assertIsNone(self.db.next_wake())

    def test_pending_request_can_be_received_while_first_waits(self):
        a = self.send("A")
        run = self.wake()
        self.take(run)
        b = self.send("B")
        self.assertEqual(self.db.view(a)["state"], "waiting")
        self.assertEqual(self.take(run)["messages"][0]["request_id"], b)
        self.answer(run, b, "received", kind="question")
        self.assertEqual(self.db.view(b)["kind"], "question")
        self.assertEqual(self.db.view(a)["state"], "waiting")

    def test_submit_retry_persists_and_same_text_can_be_new(self):
        req = self.send("repeat")
        self.db = self.open()
        self.db.recover()
        self.assertTrue(self.db.submit(req, "repeat", None)["duplicate"])
        different = self.send("repeat")
        with self.assertRaisesRegex(Rejected, "request_id_conflict"):
            self.db.submit(req, "changed", None)
        with self.assertRaisesRegex(Rejected, "database_binding_mismatch"):
            Ledger(self.path, "another chat", "test-bot")
        self.assertEqual(len(self.take(self.wake())["messages"]), 2)
        self.assertNotEqual(req, different)

    def test_wake_inflight_crash_and_single_owner(self):
        req = self.send("one")
        run = self.db.next_wake()
        self.db = self.open()
        self.db.recover()
        self.assertEqual(self.db.view(req)["wake_state"], "unknown")
        self.assertIsNone(self.db.next_wake())

        def compete(owner):
            try:
                return self.take(run, owner=owner)
            except Rejected as exc:
                return exc.code

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(compete, (key(), key())))
        self.assertEqual(outcomes.count("helper_ownership_conflict"), 1)
        outcome = next(item for item in outcomes if isinstance(item, dict))
        self.assertEqual(outcome["messages"][0]["request_id"], req)

    def test_idempotent_result_after_restart_and_no_second_claim(self):
        req = self.send("one")
        second = self.send("two")
        run = self.wake()
        op = key()
        self.assertEqual(self.take(run, op, limit=1)["messages"][0]["request_id"], req)
        rid = self.answer(run, req, "finished")["result_id"]
        self.db = self.open()
        self.db.recover()
        self.assertEqual(self.take(run, op)["messages"][0]["request_id"], req)
        self.assertEqual(self.take(run)["messages"][0]["request_id"], second)
        self.assertTrue(self.answer(run, req, "finished", rid)["duplicate"])
        with self.assertRaisesRegex(Rejected, "result_conflict"):
            self.answer(run, req, "changed", rid)
        with self.assertRaisesRegex(Rejected, "result_not_available"):
            self.db.acknowledge(second, rid)
        self.assertEqual(self.db.view(req)["text"], "finished")

    def test_wait_without_a_helper_starts_at_acceptance_and_requires_specific_work(self):
        a = self.send("A")
        self.now += 100
        run = self.wake()
        self.now += 599
        self.assertEqual(self.db.view(a)["state"], "waiting")
        self.now += 1
        self.assertEqual(self.db.view(a)["state"], "check_due")
        wrong_task = self.proof(run, request_id=key(), state="working")
        self.assertEqual(self.db.view(a, status=wrong_task)["state"], "work_unknown")

    def test_queue_capacity_does_not_prevent_retrying_an_accepted_request(self):
        self.db.queue_limit = 2
        a, b = self.send("A"), self.send("B")
        run = self.wake()
        rejected = key()
        with self.assertRaisesRegex(Rejected, "queue_full"):
            self.db.submit(rejected, "new", None)
        self.assertTrue(self.db.submit(b, "B", None)["duplicate"])
        self.now += 600
        self.assertEqual(self.db.view(b)["state"], "delivery_expired")
        self.assertEqual(self.take(run, limit=2)["state"], "ready")
        self.answer(run, a, "done")
        self.assertEqual(self.db.submit(rejected, "new", None)["state"], "accepted")
        self.assertIsNone(self.db.next_wake())

    def test_active_wait_uses_latest_run_activity_instead_of_individual_timeout(self):
        a, wait = key(), key()
        self.db.submit(a, "A", None, wait)
        run = self.wake()
        self.take(run)
        self.now += HELPER_IDLE_SECONDS - 10
        b = self.send("B")
        self.now += 5
        self.take(run)
        self.now += 5
        self.db.watch_wait(a, wait)
        self.assertEqual(self.db.view(a, status=self.proof(run, request_id=a, state="ended"))["state"], "waiting")
        self.assertFalse(self.db.advance_idle_run())

        self.now += HELPER_IDLE_SECONDS - 6
        result = self.answer(run, b, "Finished B")
        self.now += 10
        self.db.acknowledge(b, result["result_id"])
        self.now += HELPER_IDLE_SECONDS - 1
        self.db.watch_wait(a, wait)
        self.assertFalse(self.db.advance_idle_run())
        self.now += 1
        self.assertTrue(self.db.advance_idle_run())
        self.assertEqual(self.db.view(a)["state"], "idle_no_reply")
        self.assertEqual(self.db.view(b)["text"], "Finished B")

    def test_merged_answer_once_late_answer_and_followup(self):
        a, b = self.send("A"), self.send("B")
        run = self.wake()
        self.take(run)
        self.answer(run, a, "combined")
        self.assertEqual(self.db.view(a)["text"], "combined")
        self.now += HELPER_IDLE_SECONDS
        self.db.watch_wait(b, None)
        self.assertTrue(self.db.advance_idle_run())
        self.assertEqual(self.db.view(b)["state"], "idle_no_reply")
        self.answer(run, b, "late result")
        self.assertEqual(self.db.view(b)["state"], "idle_no_reply")
        self.assertEqual(self.db.view(b, recovery=True)["text"], "late result")
        followup = self.send("Any answer yet?", b)
        self.assertEqual(self.take(run)["messages"][0]["original_result"], "late result")
        result = self.answer(run, followup, "late result", reuses=b)
        self.db.acknowledge(followup, result["result_id"])
        with self.db.transaction(write=False) as db:
            self.assertEqual(self.db.request(db, b)["delivered_kind"], "followup")

    def test_new_wait_at_idle_boundary_hands_off_without_platform_exit(self):
        req, wait = key(), key()
        self.db.submit(req, "First", None, wait)
        run = self.wake()
        self.take(run)
        self.db.end_wait(req, wait)
        self.now += HELPER_IDLE_SECONDS
        second_req, second_wait = key(), key()
        self.db.submit(second_req, "Before closing boundary", None, second_wait)
        self.assertFalse(self.db.advance_idle_run())
        self.assertEqual(self.take(run)["messages"][0]["request_id"], second_req)
        self.db.end_wait(second_req, second_wait)

        self.now += HELPER_IDLE_SECONDS - 1
        self.assertFalse(self.db.advance_idle_run())
        self.now += 1
        self.assertTrue(self.db.advance_idle_run())
        self.assertIsNone(self.db.next_wake())
        next_req = self.send("After closing boundary")
        self.assertEqual(self.take(run)["state"], "closed")
        self.db.settle_run(run["id"], {**self.proof(run, grok="exited"), "platform_id": "other-run"})
        self.assertEqual(self.db.live_run()["phase"], "closing")
        next_run = self.wake()
        self.assertEqual(next_run["request_id"], next_req)
        self.take(next_run)
        self.assertEqual(self.db.live_run()["wake_id"], next_run["id"])
        with self.assertRaisesRegex(Rejected, "request_not_claimed_by_run"):
            self.answer(run, next_req, "wrong generation")

    def test_concurrent_submit_and_idle_close_agree_on_generation(self):
        req, wait = key(), key()
        self.db.submit(req, "First", None, wait)
        run = self.wake()
        self.take(run)
        self.now += HELPER_IDLE_SECONDS - 1
        self.db.watch_wait(req, wait)
        self.now += 1
        self.assertTrue(self.db.advance_idle_run())
        self.assertEqual(self.db.view(req)["state"], "idle_no_reply")
        self.now += HELPER_IDLE_SECONDS
        new_req = key()
        start = threading.Barrier(2)

        def race(action, *args):
            start.wait(timeout=3)
            return action(*args)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            submission = pool.submit(race, self.db.submit, new_req, "Racing request", None, key())
            closure = pool.submit(race, self.db.advance_idle_run)
            self.assertEqual(submission.result()["state"], "accepted")
            closed = closure.result()
        if closed:
            self.assertEqual(self.take(run)["state"], "closed")
            run = self.wake()
        self.assertEqual(self.take(run)["messages"][0]["request_id"], new_req)

    def test_empty_polls_do_not_keep_overlapping_waits_alive_past_first_interval(self):
        req, first, second = key(), key(), key()
        self.db.submit(req, "First", None, first)
        run = self.wake()
        self.take(run)
        self.assertTrue(self.db.submit(req, "First", None, second)["duplicate"])
        for _ in range((HELPER_IDLE_SECONDS - 1) // 12):
            self.now += 12
            self.db.watch_wait(req, first)
            self.db.watch_wait(req, second)
            self.assertEqual(self.take(run)["state"], "pending")
            self.assertFalse(self.db.advance_idle_run())
        self.now += 12
        self.assertTrue(self.db.advance_idle_run())
        self.assertEqual(self.db.view(req)["state"], "idle_no_reply")
        self.assertEqual(self.take(run)["state"], "pending")
        self.now += HELPER_IDLE_SECONDS - 1
        self.db.end_wait(req, second)
        self.db.watch_wait(req, first)  # A delayed HTTP request cannot reopen an ended wait.
        self.db.submit(req, "First", None, key())
        with self.db.transaction(write=False) as db:
            self.assertEqual([row[0] for row in db.execute("SELECT ended FROM muse_waits")], [1, 1])
        self.assertFalse(self.db.advance_idle_run())
        self.now += 1
        self.assertTrue(self.db.advance_idle_run())
        self.assertEqual(self.take(run)["state"], "closed")

    def test_grace_survives_restart_and_only_new_muse_requests_restart_it(self):
        a, b = self.send("A"), self.send("B")
        run = self.wake()
        self.take(run)
        self.now += HELPER_IDLE_SECONDS
        self.db.watch_wait(a, None)
        self.db.watch_wait(b, None)
        self.assertTrue(self.db.advance_idle_run())
        self.assertEqual([self.db.view(req)["state"] for req in (a, b)], ["idle_no_reply", "idle_no_reply"])

        self.now += HELPER_IDLE_SECONDS - 1
        saved = self.answer(run, a, "Late A")
        self.db = self.open()
        self.db.recover()
        self.assertEqual(self.db.view(a, recovery=True)["result_id"], saved["result_id"])
        self.assertFalse(self.db.advance_idle_run())
        self.now += 1
        self.assertTrue(self.db.advance_idle_run())
        self.assertEqual(self.take(run)["state"], "closed")

    def test_new_muse_request_during_grace_reuses_the_current_run(self):
        a = self.send("A")
        run = self.wake()
        self.take(run)
        self.now += HELPER_IDLE_SECONDS
        self.db.watch_wait(a, None)
        self.assertTrue(self.db.advance_idle_run())

        self.now += HELPER_IDLE_SECONDS - 1
        b, wait = key(), key()
        self.db.submit(b, "New B", None, wait)
        self.assertEqual(self.take(run)["messages"][0]["request_id"], b)
        self.now += 1
        self.assertFalse(self.db.advance_idle_run())
        self.assertIsNone(self.db.next_wake())
        self.answer(run, b, "B result")
        self.db.end_wait(b, wait)
        self.now += HELPER_IDLE_SECONDS
        self.assertTrue(self.db.advance_idle_run())
        self.assertEqual(self.take(run)["state"], "closed")

    def test_disconnected_muse_wait_expires_and_idle_deadline_survives_restart(self):
        req, wait = key(), key()
        self.db.submit(req, "First", None, wait)
        run = self.wake()
        self.take(run)
        self.now += 12
        self.db.watch_wait(req, wait)
        self.now += 20
        self.db = self.open()
        self.db.recover()
        self.now += HELPER_IDLE_SECONDS - 32 - 1
        self.assertFalse(self.db.advance_idle_run())
        self.now += 1
        self.assertTrue(self.db.advance_idle_run())
        self.assertEqual(self.take(run)["state"], "closed")

    def test_end_before_delayed_submit_does_not_revive_wait_or_lose_message(self):
        req, wait = key(), key()
        self.db.end_wait(req, wait)
        self.db.submit(req, "Delayed submit", None, wait)
        run = self.wake()
        self.assertEqual(self.take(run)["messages"][0]["request_id"], req)
        self.now += HELPER_IDLE_SECONDS
        self.assertTrue(self.db.advance_idle_run())

    def test_existing_ledger_gets_full_interval_after_schema_upgrade(self):
        req = self.send("Existing request")
        run = self.wake()
        self.take(run)
        result = self.answer(run, req, "Existing answer")
        with self.db.transaction() as db:
            db.execute("ALTER TABLE runs RENAME COLUMN wait_tracking_since TO idle_since")
            db.execute("ALTER TABLE runs ADD COLUMN idle_observed REAL")
            db.execute("UPDATE runs SET idle_since=?, idle_observed=?", (self.now, self.now))
            db.execute("ALTER TABLE runs DROP COLUMN last_activity")
            db.execute("ALTER TABLE runs DROP COLUMN muse_idle_closed_at")
            db.execute("DROP TABLE muse_waits")
        self.now += 900
        self.db = self.open()
        self.db.recover()
        self.assertEqual(self.db.view(req)["result_id"], result["result_id"])
        self.now += HELPER_IDLE_SECONDS - 1
        self.assertFalse(self.db.advance_idle_run())
        self.now += 1
        self.assertTrue(self.db.advance_idle_run())

    def test_late_answer_while_closing_is_kept_for_original_request(self):
        old, wait = key(), key()
        self.db.submit(old, "Finish the first task", None, wait)
        run = self.wake()
        self.take(run)
        pending, pending_wait = key(), key()
        self.db.submit(pending, "Unclaimed before close", None, pending_wait)
        self.db.end_wait(pending, pending_wait)
        self.now += HELPER_IDLE_SECONDS
        self.db.watch_wait(old, wait)
        self.assertTrue(self.db.advance_idle_run())
        self.now += HELPER_IDLE_SECONDS
        self.assertTrue(self.db.advance_idle_run())
        self.assertEqual(self.db.view(pending)["state"], "idle_no_reply")
        self.db = self.open()
        self.db.recover()
        successor = self.wake()
        self.assertEqual(successor["request_id"], pending)
        followup = self.send("Any update?", old)
        self.assertEqual(self.take(run)["state"], "closed")
        saved = self.answer(run, old, "Late result")
        self.assertEqual(self.db.view(old)["state"], "idle_no_reply")
        self.assertEqual(self.db.view(old, recovery=True)["result_id"], saved["result_id"])
        with self.assertRaisesRegex(Rejected, "request_not_claimed_by_run"):
            self.answer(run, followup, "Wrong generation")
        pulled = self.take(successor)["messages"]
        self.assertEqual([item["request_id"] for item in pulled], [pending, followup])
        self.assertEqual(pulled[1]["original_result"], "Late result")
        self.answer(successor, pending, "Handled after transfer")
        self.assertEqual(self.db.view(pending)["state"], "idle_no_reply")
        self.assertEqual(self.db.view(pending, recovery=True)["text"], "Handled after transfer")
        self.db.settle_run(run["id"], self.proof(run, grok="exited"))
        self.assertTrue(self.answer(run, old, "Late result", saved["result_id"])["duplicate"])

    def test_restart_migrates_legacy_closing_run_to_one_successor(self):
        claimed = self.send("Already in progress")
        old = self.wake()
        self.take(old)
        pending = self.send("Still unclaimed")
        with self.db.transaction() as db:
            db.execute("UPDATE runs SET phase='closing' WHERE id=?", (old["id"],))
            db.execute("DROP INDEX one_live_run")
            db.execute("""
                CREATE UNIQUE INDEX one_live_run ON runs((1))
                WHERE phase IN ('sending','unknown','accepted','active','closing')
            """)
        self.now += 1
        later = self.send("Arrived after closing")

        self.db = self.open()
        self.db.recover()
        self.db.recover()
        self.db.queue_limit = 3
        another = self.send("Old claimed work does not fill the new queue")
        successor = self.wake()
        self.assertEqual(successor["request_id"], pending)
        self.assertIsNone(self.db.next_wake())
        pulled = [message["request_id"] for message in self.take(successor)["messages"]]
        self.assertEqual(pulled, [pending, later, another])
        self.assertEqual(self.take(old)["state"], "closed")
        self.answer(old, claimed, "Saved by its original helper")
        self.assertEqual(self.db.view(claimed)["text"], "Saved by its original helper")

    def test_local_journal_reuses_operation_after_client_restart(self):
        journal = Journal(self.root / "muse.sqlite3")
        body = {"request_id": key(), "text": "request"}
        op = journal.save("submit", body)
        restored = Journal(journal.path)
        self.assertEqual(restored.load(op), ("submit", body))
        self.assertEqual(restored.incomplete()[0]["operation"], op)
        self.assertEqual(journal.owner(), restored.owner())
        restored.done(op)
        self.assertFalse(journal.incomplete())

    def test_transport_distinguishes_preconnect_failures_from_lost_responses(self):
        for cause, not_sent in ((socket.gaierror(), True), (ConnectionRefusedError(), True),
                                (TimeoutError(), False), (ConnectionResetError(), False)):
            with self.subTest(cause=type(cause)), patch("urllib.request.build_opener") as opener:
                opener.return_value.open.side_effect = URLError(cause)
                with self.assertRaises(APIError) as failure:
                    post("https://example.invalid", "fixture", {})
                self.assertEqual(failure.exception.not_sent, not_sent)

    def test_wake_retries_survive_restart_and_only_transfer_unsent_followups(self):
        first = self.send("First task")
        run = self.db.next_wake()
        second = self.send("Follow-up during first attempt")
        bridge = Bridge({"public_base": "https://bridge.invalid", "webhook_url": "https://webhook.invalid",
                         "webhook_key": "fixture"}, self.db)
        for delay in (5, 10, None):
            with patch("gb_muse.server.post", side_effect=APIError("connection_refused", not_sent=True)):
                with self.assertLogs("gb_muse", level="WARNING"):
                    bridge.dispatch(run)
            self.db = bridge.db = self.open()
            self.db.recover()
            if delay:
                self.now += delay - 1
                self.assertIsNone(self.db.next_wake())
                self.now += 1
                retry = self.db.next_wake()
                self.assertEqual(retry, run)
        self.assertEqual(self.db.view(first)["state"], "wake_not_sent")
        successor = self.wake()
        self.assertNotEqual(successor["id"], run["id"])
        self.assertEqual(successor["request_id"], second)
        self.assertEqual([r["request_id"] for r in self.take(successor)["messages"]], [second])

    def test_truncated_webhook_errors_keep_http_semantics_and_worker_progress(self):
        first = self.send("First")
        run = self.db.next_wake()
        second = self.send("Not in the first Webhook")
        bridge = Bridge({"public_base": "https://bridge.invalid", "webhook_url": "https://webhook.invalid",
                         "webhook_key": "fixture"}, self.db)

        def dispatch_error(code, headers):
            class Truncated(BytesIO):
                def read(self, size=-1):
                    raise IncompleteRead(b"partial", 9)
            error = HTTPError("https://webhook.invalid", code, "error", headers, Truncated())
            with patch("urllib.request.build_opener") as opener, self.assertLogs("gb_muse", level="WARNING"):
                opener.return_value.open.side_effect = error
                bridge.dispatch(run)

        dispatch_error(429, {"Retry-After": "12"})
        self.now += 11
        self.assertIsNone(self.db.next_wake())
        self.now += 1
        self.assertEqual(self.db.next_wake(), run)
        dispatch_error(400, {})
        self.assertEqual(self.db.view(first)["state"], "webhook_rejected")
        run = self.db.next_wake()
        self.assertEqual(run["request_id"], second)
        dispatch_error(503, {})
        self.db.recover()
        self.now += 3600
        self.assertIsNone(self.db.next_wake())
        self.assertEqual(self.db.live_run()["phase"], "unknown")
        self.assertEqual(self.take(run)["messages"][0]["request_id"], second)

    def test_rate_limit_applies_to_successor_and_late_reply_cannot_undo_claim(self):
        first = self.send("First")
        run = self.db.next_wake()
        second = self.send("Second")
        delay = self.db.delivery_seconds + 1
        self.db.wake_outcome(run["id"], "rate_limited", retry_after=delay)
        self.assertEqual(self.db.view(first)["state"], "webhook_rejected")
        self.now += delay - 1
        self.assertIsNone(self.db.next_wake())
        self.now += 1
        successor = self.db.next_wake()
        self.assertEqual(successor["request_id"], second)
        self.take(successor)
        self.assertEqual(self.db.wake_outcome(successor["id"], "rate_limited"), "active")
        self.assertIsNone(self.db.next_wake())

    def test_wait_window_is_read_only_and_uses_the_configured_deadlines(self):
        self.db = Ledger(self.path, "test-chat", "test-bot", now=lambda: self.now,
                         delivery_seconds=17, reply_seconds=23)
        req = self.send("Await delivery")

        def message():
            return ledger_status(self.path, self.now)["messages"][0]

        self.now += 16
        self.assertIsNone(message()["wait_window"])
        self.now += 1
        self.assertEqual((message()["state"], message()["wait_window"]), ("queued", "delivery_due"))
        run = self.wake()
        self.now += 22
        self.assertIsNone(message()["wait_window"])
        self.now += 1
        self.assertEqual(message()["wait_window"], "reply_due")
        self.assertIsNone(message()["wait_end"])
        self.assertEqual(self.db.view(req)["state"], "check_due")
        self.take(run)
        self.now += 3600
        self.assertEqual(message()["state"], "claimed")
        self.assertIsNone(message()["wait_window"])

    def test_muse_client_finishes_one_wait_across_polls_and_retries_with_new_wait_id(self):
        journal = Journal(self.root / "muse.sqlite3")
        cfg = {"base": "http://127.0.0.1", "allow_local": True, "chat": "test-chat", "token": "fixture"}
        calls = []

        def transport(url, token, payload, **kwargs):
            action = url.rsplit("/", 1)[-1]
            calls.append((action, payload))
            if action == "watch":
                outcome = next(watches)
                if isinstance(outcome, APIError):
                    raise outcome
                return {"state": outcome, "request_id": payload["request_id"], "result_id": key()}
            return {"state": "accepted"}

        watches = iter(("queued", "waiting", APIError("transport_timeout"), "result"))
        with patch("gb_muse.client.post", side_effect=transport), patch("gb_muse.client.emit"):
            self.assertEqual(perform("muse", "ask", SimpleNamespace(text="Question", reply_to=None),
                                     cfg, journal), 1)
            operation = journal.incomplete()[0]["operation"]
            self.assertEqual(perform("muse", "retry", SimpleNamespace(operation=operation), cfg, journal), 0)
        self.assertEqual([action for action, _ in calls], ["submit", "watch", "watch", "watch", "end_wait",
                                                          "submit", "watch", "ack", "end_wait"])
        self.assertEqual(len({payload["request_id"] for _, payload in calls}), 1)
        first_wait = {payload["wait_id"] for _, payload in calls[:5]}
        retry_wait = {payload["wait_id"] for action, payload in calls[5:] if action != "ack"}
        self.assertEqual(len(first_wait), 1)
        self.assertEqual(len(retry_wait), 1)
        self.assertTrue(first_wait.isdisjoint(retry_wait))
        self.assertFalse(journal.incomplete())

    def test_grok_single_poll_returns_empty_and_preserves_mode_on_retry(self):
        journal = Journal(self.root / "grok.sqlite3")
        cfg = {"base": "http://127.0.0.1", "allow_local": True, "wake": key(), "token": "fixture"}
        args = SimpleNamespace(limit=4, once=True)
        pending = {"state": "pending"}
        with patch("gb_muse.client.post", side_effect=[pending, APIError("transport_timeout"), pending]) as post_mock:
            with patch("gb_muse.client.emit") as emit:
                self.assertEqual(perform("grok", "wait", args, cfg, journal), 0)
                emit.assert_called_with(pending)
                self.assertEqual(post_mock.call_count, 1)
                self.assertFalse(journal.incomplete())

                self.assertEqual(perform("grok", "wait", args, cfg, journal), 1)
                operation = journal.incomplete()[0]["operation"]
                self.assertEqual(perform("grok", "retry", SimpleNamespace(operation=operation), cfg, journal), 0)
                emit.assert_called_with(pending)
        payloads = [call.args[2] for call in post_mock.call_args_list]
        self.assertTrue(all(set(payload) == {"wake", "owner", "pull_id", "limit"} for payload in payloads))
        self.assertNotEqual(payloads[0]["pull_id"], payloads[1]["pull_id"])
        self.assertEqual(payloads[1], payloads[2])
        self.assertFalse(journal.incomplete())

    def test_wait_retry_keeps_polling_same_pull_and_checks_the_destination(self):
        cfg = {"base": "https://bridge.invalid", "wake": key(), "token": "fixture"}
        journal = Journal(self.root / "helper.sqlite3")
        with patch("gb_muse.client.emit"), patch("gb_muse.client.post") as transport:
            transport.side_effect = APIError("timeout")
            self.assertEqual(perform("grok", "wait", SimpleNamespace(limit=2), cfg, journal), 1)
            operation = SimpleNamespace(operation=journal.incomplete()[0]["operation"])
            first_call = transport.call_args
            transport.reset_mock()
            for changed in ({"wake": key()}, {"base": "https://elsewhere.invalid"}):
                with self.assertRaisesRegex(JournalTargetError, "destination_mismatch"):
                    perform("grok", "retry", operation, {**cfg, **changed}, journal)
            transport.assert_not_called()
            transport.side_effect = [{"state": "pending"}, {"state": "ready", "messages": []}]
            self.assertEqual(perform("grok", "retry", operation, cfg, journal), 0)
            self.assertEqual(transport.call_args_list, [first_call, first_call])

    def test_legacy_journal_requires_explicit_original_destination(self):
        path = self.root / "old.sqlite3"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE operations (id TEXT PRIMARY KEY,route TEXT,payload TEXT,complete INTEGER,created REAL)")
            db.execute("INSERT INTO operations VALUES ('old','submit',?,0,0)",
                       (json.dumps({"request_id": key(), "text": "Only for original chat"}),))
        journal = Journal(path)
        cfg = {"base": "https://bridge.invalid", "chat": "original", "token": "fixture"}
        args = SimpleNamespace(operation="old")
        with patch("gb_muse.client.emit"), patch("gb_muse.client.post") as transport:
            with self.assertRaisesRegex(JournalTargetError, "original_destination_required"):
                perform("muse", "retry", args, cfg, journal)
            args.original_target = [cfg["base"], "other"]
            with self.assertRaises(JournalTargetError):
                perform("muse", "retry", args, cfg, journal)
            transport.assert_not_called()
            args.original_target = [cfg["base"], cfg["chat"]]
            transport.return_value = {"state": "idle_no_reply"}
            self.assertEqual(perform("muse", "recover", args, cfg, journal), 1)
            transport.reset_mock()
            # Once bound, even an explicit argument cannot redirect the operation.
            args.original_target = [cfg["base"], "other"]
            with self.assertRaisesRegex(JournalTargetError, "destination_mismatch"):
                perform("muse", "retry", args, {**cfg, "chat": "other"}, Journal(path))
            transport.assert_not_called()

    def test_upgrade_moves_stranded_followup_to_existing_helper_only_once(self):
        first = self.send("Only this request was in the old Webhook")
        old = self.db.next_wake()
        pending = self.send("Stranded follow-up")
        # Recreate the records left by the old rejection path, with a newer live helper.
        with self.db.transaction() as db:
            db.execute("UPDATE runs SET phase='rejected' WHERE id=?", (old["id"],))
            db.execute("UPDATE requests SET wait_end='webhook_rejected' WHERE id=?", (pending,))
        newer = self.send("New task")
        live = self.wake()
        self.take(live)
        self.db = self.open()
        self.db.recover()
        self.db.recover()
        self.assertEqual(live["request_id"], newer)
        self.assertEqual([row["request_id"] for row in self.take(live)["messages"]], [pending])
        self.assertEqual(self.take(live)["state"], "pending")
        self.assertIsNone(self.db.next_wake())
        self.answer(live, pending, "Recovered follow-up")
        self.assertEqual(self.db.view(pending)["state"], "webhook_rejected")
        self.assertEqual(self.db.view(pending, recovery=True)["text"], "Recovered follow-up")
        self.assertEqual(self.db.view(first)["state"], "webhook_rejected")

    def test_stdout_ack_failure_retries_only_ack_until_explicit_recovery(self):
        cfg = {"base": "https://bridge.invalid", "chat": "original", "token": "fixture"}
        journal = Journal(self.root / "muse.sqlite3")
        result = {"state": "result", "result_id": key(), "text": "Print once"}
        routes, outputs = [], []
        def transport(url, token, data, **kwargs):
            route = url.rsplit("/", 1)[-1]
            routes.append(route)
            if route in ("watch", "lookup"):
                return {**result, "request_id": data["request_id"]}
            if route == "ack":
                if routes.count("ack") < 3:
                    raise APIError("ack_timeout")
                return {"state": "acknowledged"}
            return {"state": "accepted"}

        with patch("gb_muse.client.post", side_effect=transport), patch(
                "gb_muse.client.emit", side_effect=lambda value, *err: None if err else outputs.append(value)):
            self.assertEqual(perform("muse", "ask", SimpleNamespace(text="Request", reply_to=None), cfg, journal), 0)
            args = SimpleNamespace(operation=journal.incomplete()[0]["operation"])
            self.assertEqual(perform("muse", "retry", args, cfg, Journal(journal.path)), 1)
            self.assertEqual(perform("muse", "retry", args, cfg, journal), 0)
            self.assertEqual(routes, ["submit", "watch", "ack", "end_wait", "ack", "ack"])
            self.assertFalse(journal.incomplete())
            self.assertEqual(sum(o.get("text") == "Print once" for o in outputs), 1)
            self.assertEqual(perform("muse", "recover", args, cfg, journal), 0)
            self.assertEqual(routes[-2:], ["lookup", "ack"])
            self.assertEqual(sum(o.get("text") == "Print once" for o in outputs), 2)

    def test_worker_closes_grok_client_long_poll_without_status_command(self):
        token = secrets.token_urlsafe(36)
        bridge = Bridge({"chat": "test-chat", "muse_token": token}, self.db)
        journal = Journal(self.root / "grok.sqlite3")
        self.owner = journal.owner()
        pending = threading.Event()
        original_pull = self.db.pull

        def pull(*args):
            result = original_pull(*args)
            if result["state"] == "pending":
                pending.set()
            return result

        req = {"chat": "test-chat", "request_id": key(), "wait_id": key()}
        with concurrent.futures.ThreadPoolExecutor() as pool, make_server(bridge, 0) as server:
            pool.submit(server.serve_forever)
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                post(base + "/v1/muse/submit", token, {**req, "text": "Question"})
                run = self.wake()
                self.take(run)
                post(base + "/v1/muse/end_wait", token, req)
                cfg = {"base": base, "allow_local": True, "wake": run["id"], "token": run["secret"]}
                worker = pool.submit(bridge.worker)
                with patch.object(self.db, "pull", side_effect=pull), patch("gb_muse.client.emit") as emit:
                    helper = pool.submit(perform, "grok", "wait", SimpleNamespace(limit=4), cfg, journal)
                    self.assertTrue(pending.wait(3))
                    self.now += HELPER_IDLE_SECONDS
                    self.assertEqual(helper.result(timeout=3), 0)
                    emit.assert_called_with({"state": "closed"})
                self.assertFalse(journal.incomplete())
                self.assertEqual(self.db.live_run()["phase"], "closing")
                self.assertIsNone(self.db.next_wake())
            finally:
                bridge.stop.set()
                bridge.notify()
                server.shutdown()
            worker.result(timeout=3)

    def test_worker_releases_muse_http_waits_before_grok_wait(self):
        token = secrets.token_urlsafe(36)
        probes = []
        bridge = Bridge({"chat": "test-chat", "muse_token": token}, self.db, status=probes.append)
        waiting = threading.Event()
        seen = set()
        original_watch = bridge.watch_client

        def watch(request_id, wait_id):
            value = original_watch(request_id, wait_id)
            if value["state"] == "waiting":
                seen.add(request_id)
                if len(seen) == 2:
                    waiting.set()
            return value

        requests = [{"chat": "test-chat", "request_id": key(), "wait_id": key()} for _ in range(2)]
        with concurrent.futures.ThreadPoolExecutor() as pool, make_server(bridge, 0) as server:
            pool.submit(server.serve_forever)
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                for req in requests:
                    post(base + "/v1/muse/submit", token, {**req, "text": "Question"})
                run = self.wake()
                self.take(run)
                helper = {"wake": run["id"], "owner": self.owner, "pull_id": key(), "limit": 4}
                with patch.object(bridge, "watch_client", side_effect=watch):
                    watches = [pool.submit(post, base + "/v1/muse/watch", token, req) for req in requests]
                    self.assertTrue(waiting.wait(3))
                    grok = pool.submit(post, base + "/v1/grok/pull", run["secret"], helper)
                    worker = pool.submit(bridge.worker)
                    self.now += HELPER_IDLE_SECONDS - 1
                    for req in requests:
                        self.db.watch_wait(req["request_id"], req["wait_id"])
                    self.now += 1
                    self.assertEqual([future.result(timeout=3)["state"] for future in watches],
                                     ["idle_no_reply", "idle_no_reply"])
                    self.assertFalse(grok.done())
                    self.assertFalse(probes)
                    self.now += HELPER_IDLE_SECONDS
                    self.assertEqual(grok.result(timeout=3)["state"], "closed")
                    self.assertIsNone(self.db.next_wake())
            finally:
                bridge.stop.set()
                bridge.notify()
                server.shutdown()
            worker.result(timeout=3)

    def test_http_auth_role_separation_and_storage_failure(self):
        token = secrets.token_urlsafe(36)
        bridge = Bridge({"chat": "test-chat", "muse_token_sha256": hashlib.sha256(token.encode()).hexdigest()}, self.db)
        with make_server(bridge, 0) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(server.shutdown)
            base = f"http://127.0.0.1:{server.server_port}/v1/"
            req = {"chat": "test-chat", "request_id": key(), "text": "one"}
            with self.assertRaisesRegex(APIError, "unauthorized"):
                post(base + "muse/submit", "wrong", req)
            with self.assertRaisesRegex(APIError, "wrong_chat"):
                post(base + "muse/submit", token, {**req, "chat": "other"})
            with self.assertRaisesRegex(APIError, "invalid_run_credential"):
                post(base + "grok/pull", token, {"wake": key(), "owner": key(), "pull_id": key(), "limit": 1})
            self.assertEqual(post(base + "muse/submit", token, req)["state"], "accepted")
            bridge.db.path = self.root / "missing" / "bridge.sqlite3"
            with self.assertLogs("gb_muse", level="ERROR"):
                with self.assertRaisesRegex(APIError, "storage_unavailable"):
                    post(base + "muse/submit", token, {**req, "request_id": key()})

    def test_webhook_drops_http_response_after_accepting(self):
        received = []

        class DropReply(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.close_connection = True

        req = self.send("Webhook contains first text.")
        with ThreadingHTTPServer(("127.0.0.1", 0), DropReply) as webhook:
            thread = threading.Thread(target=webhook.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(webhook.shutdown)
            bridge = Bridge({"public_base": "http://127.0.0.1",
                             "webhook_url": f"http://127.0.0.1:{webhook.server_port}/",
                             "webhook_key": "fixture"}, self.db)
            run = self.db.next_wake()
            with self.assertLogs("gb_muse", level="WARNING"):
                bridge.dispatch(run)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["first_message"], {
                "request_id": req, "text": "Webhook contains first text.", "reply_to": None})
        self.db = self.open()
        self.db.recover()
        self.assertIsNone(self.db.next_wake())
        self.assertEqual(self.take(run)["messages"][0]["request_id"], req)

    def test_http_retry_when_submit_and_answer_responses_are_lost(self):
        token = secrets.token_urlsafe(36)
        bridge = Bridge({"chat": "test-chat", "muse_token": token}, self.db)
        lost = set()

        class DropOnce(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                result = bridge.handle(self.path, self.headers["Authorization"][7:], data)
                if self.path not in lost:
                    lost.add(self.path)
                    self.close_connection = True
                    return
                raw = json.dumps(result).encode()
                self.send_response(200)
                self.send_header("X-GB-Muse", "1")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        with ThreadingHTTPServer(("127.0.0.1", 0), DropOnce) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(server.shutdown)
            base = f"http://127.0.0.1:{server.server_port}/v1/"
            request_id = key()
            payload = {"chat": "test-chat", "request_id": request_id, "text": "one"}
            self.assertTrue(post(base + "muse/submit", token, payload, attempts=2,
                                 expect_bridge=True)["duplicate"])
            run = self.wake()
            self.take(run)
            answer = {"wake": run["id"], "owner": self.owner, "request_id": request_id,
                      "result_id": key(), "kind": "answer", "text": "one result"}
            self.assertTrue(post(base + "grok/answer", run["secret"], answer, attempts=2,
                                 expect_bridge=True)["duplicate"])
        self.db = self.open()
        self.db.recover()
        self.assertEqual(self.db.view(request_id)["result_id"], answer["result_id"])
        with self.db.transaction(write=False) as db:
            for table in ("runs", "requests", "results"):
                self.assertEqual(db.execute("SELECT count(*) FROM " + table).fetchone()[0], 1)

    def test_idle_ledger_paths_skip_begin_immediate_write_lock(self):
        writes = []
        original_tx = self.db.transaction

        def track_tx(write=True):
            writes.append(write)
            return original_tx(write=write)

        # 1. Idle advance_idle_run / next_wake only use read-only transactions.
        with patch.object(self.db, "transaction", side_effect=track_tx):
            self.assertFalse(self.db.advance_idle_run())
            self.assertIsNone(self.db.next_wake())
        self.assertTrue(writes and all(w is False for w in writes))

        # 2. Active run with no ready queued work: next_wake/advance_idle_run/view/pull(pending) stay read-only.
        req = self.send("Read-only checks")
        run = self.wake()
        self.take(run)
        writes.clear()
        with patch.object(self.db, "transaction", side_effect=track_tx):
            self.assertFalse(self.db.advance_idle_run())
            self.assertIsNone(self.db.next_wake())
            self.assertEqual(self.db.view(req)["state"], "waiting")
            self.assertEqual(self.take(run)["state"], "pending")
        self.assertTrue(writes and all(w is False for w in writes))

        # 3. After closing, pull(closed) and view(wait_end) stay read-only; check_due view stays read-only.
        self.now += HELPER_IDLE_SECONDS
        self.assertTrue(self.db.advance_idle_run())
        writes.clear()
        with patch.object(self.db, "transaction", side_effect=track_tx):
            self.assertEqual(self.take(run)["state"], "closed")
            self.assertEqual(self.db.view(req)["state"], "idle_no_reply")
        self.assertTrue(writes and all(w is False for w in writes))

        req2 = self.send("Check due read-only")
        self.now += 100
        run2 = self.wake()
        self.now += self.db.reply_seconds
        writes.clear()
        with patch.object(self.db, "transaction", side_effect=track_tx):
            self.assertEqual(self.db.view(req2)["state"], "check_due")
        self.assertEqual(writes, [False])


if __name__ == "__main__":
    unittest.main()
