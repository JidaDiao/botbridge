"""Durable routing for the unified request API."""

from contextlib import closing
import json
import logging
import re
import secrets
import sqlite3
import time

from .ledger import Rejected


LOG = logging.getLogger("gb_muse.router")
ID = re.compile(r"[0-9a-f]{32}")
NON_TEXT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
ROUTES = {"muse": {"dot", "grok"}, "dot": {"grok"}, "grok": {"dot"}}
PENDING = {"queued", "delivered"}
MAX_WAIT = 8
SCHEMA = """
CREATE TABLE IF NOT EXISTS route_binding (
    slot INTEGER PRIMARY KEY CHECK (slot = 1), name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS route_requests (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL,
    text TEXT NOT NULL, reply_to TEXT REFERENCES route_requests(id),
    state TEXT NOT NULL DEFAULT 'queued', reply TEXT, kind TEXT, error TEXT,
    grok_id TEXT UNIQUE, reply_token TEXT, dot_context TEXT, attempts INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL, next_attempt REAL NOT NULL, deadline REAL NOT NULL, delivered_at REAL
);
CREATE INDEX IF NOT EXISTS route_queue ON route_requests (target, state, created);
"""


def identifier(value):
    return isinstance(value, str) and ID.fullmatch(value) is not None


def valid_text(value):
    if not isinstance(value, str) or not value.strip() or NON_TEXT.search(value):
        return False
    try:
        return len(value.encode("utf-8")) <= 32 * 1024
    except UnicodeError:
        return False


class Router:
    def __init__(self, database, grok_ledger, notify, *, now=time.time, binding=None,
                 grok_view=None, delivery_seconds=600, reply_seconds=600, queue_limit=64,
                 wait_slots=None):
        self.database = database
        self.grok = grok_ledger
        self.grok_view = grok_view or (lambda request_id: self.grok.view(request_id, status={}))
        self.notify = notify
        self.now = now
        self.delivery_seconds = delivery_seconds
        self.reply_seconds = reply_seconds
        self.queue_limit = queue_limit
        self.wait_slots = wait_slots
        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            if binding is not None:
                bound = json.dumps(binding, ensure_ascii=False)
                db.execute("INSERT OR IGNORE INTO route_binding VALUES (1, ?)", (bound,))
                if db.execute("SELECT name FROM route_binding WHERE slot=1").fetchone()[0] != bound:
                    raise Rejected("route_binding_mismatch")

    def connect(self):
        db = sqlite3.connect(self.database, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def submit(self, source, target, request_id, text, reply_to=None):
        if not isinstance(target, str) or target not in ROUTES.get(source, set()):
            raise Rejected("route_not_allowed", 403)
        if not identifier(request_id) or not valid_text(text) or (reply_to is not None and not identifier(reply_to)):
            raise Rejected("invalid_request", 400)
        now = self.now()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM route_requests WHERE id=?", (request_id,)).fetchone()
            if row:
                if (row["source"], row["target"], row["text"], row["reply_to"]) != (source, target, text, reply_to):
                    raise Rejected("request_id_conflict")
            else:
                if reply_to and not db.execute(
                    "SELECT 1 FROM route_requests WHERE id=? AND source=? AND target=?",
                    (reply_to, source, target),
                ).fetchone():
                    raise Rejected("unknown_reply_to", 404)
                count = db.execute("""SELECT count(*) FROM route_requests
                    WHERE target=? AND state IN ('queued','handoff','delivered') AND deadline>?""", (target, now)).fetchone()[0]
                if count >= self.queue_limit:
                    raise Rejected("queue_full", 429)
                db.execute("""INSERT INTO route_requests
                    (id,source,target,text,reply_to,grok_id,reply_token,created,next_attempt,deadline)
                    VALUES (?,?,?,?,?,?,?,?,?,?)""", (
                    request_id, source, target, text, reply_to,
                    secrets.token_hex(16) if target == "grok" else None,
                    secrets.token_hex(16) if target == "dot" else None,
                    now, now, now + self.delivery_seconds,
                ))
        if not row:
            LOG.info("route_queued request=%s source=%s target=%s", request_id, source, target)
            return {"request_id": request_id, "state": "queued"}
        return {**self.snapshot(row), "duplicate": True}

    def snapshot(self, row):
        state = row["state"]
        result = {"request_id": row["id"], "state": state}
        observed_at = self.now()
        if state in ("handoff", "forwarded"):
            try:
                legacy = self.grok_view(row["grok_id"])
            except Rejected as error:
                if state != "handoff" or error.status != 404:
                    raise
                return {**result, "state": "queued" if row["deadline"] > observed_at else "expired"}
            phase = legacy["state"]
            deadline = row["deadline"]
            # Credit the reply window only while delivery is still open. A handoff
            # that has already missed its deadline must not look pending again.
            if state == "handoff" and row["deadline"] > observed_at:
                deadline += self.delivery_seconds + self.reply_seconds
            # The legacy read can be slow. Judge this poll by the time it started,
            # so the read itself cannot turn an on-time observation into expired.
            pending = deadline > observed_at
            if phase == "result":
                # Polls can first observe a reply after the route deadline.
                # Its ledger save time, not the observation time, decides.
                saved = legacy.get("saved")
                if type(saved) not in (int, float) or saved >= deadline:
                    return {**result, "state": "expired"}
                return {**result, "state": "answered", "reply": legacy["text"], "kind": legacy["kind"]}
            if phase in ("queued", "waiting", "check_due") and pending:
                return {**result, "state": "queued" if phase == "queued" else "delivered"}
            if phase in ("queued", "waiting", "check_due", "delivery_expired", "idle_no_reply"):
                return {**result, "state": "expired", "error": phase}
            return {**result, "state": "delivery_failed", "error": phase}
        if state == "answered":
            result.update(reply=row["reply"], kind=row["kind"])
        elif state in PENDING and row["deadline"] <= observed_at:
            result.update(state="expired")
        if row["error"]:
            result["error"] = row["error"]
        return result

    def result(self, source, request_id, wait_seconds=0):
        if not identifier(request_id) or type(wait_seconds) is not int or not 0 <= wait_seconds <= MAX_WAIT:
            raise Rejected("invalid_result_query", 400)
        acquired = False
        if wait_seconds and self.wait_slots is not None:
            acquired = self.wait_slots.acquire(blocking=False)
            if not acquired:
                wait_seconds = 0
        try:
            return self._await_result(source, request_id, wait_seconds)
        finally:
            if acquired:
                self.wait_slots.release()

    def _await_result(self, source, request_id, wait_seconds):
        end = time.monotonic() + wait_seconds
        while True:
            with closing(self.connect()) as db:
                row = db.execute("SELECT * FROM route_requests WHERE id=? AND source=?", (request_id, source)).fetchone()
            if row is None:
                raise Rejected("request_not_found", 404)
            result = self.snapshot(row)
            remaining = end - time.monotonic()
            if result["state"] not in PENDING or remaining <= 0:
                return result
            time.sleep(min(0.25, remaining))

    def maintenance(self):
        now = self.now()
        with closing(self.connect()) as db, db:
            expired = db.execute("UPDATE route_requests SET state='expired' WHERE state IN ('queued','delivered') AND deadline<=?",
                                 (now,)).rowcount
        if expired:
            LOG.warning("route_expired count=%s", expired)

    def claim_dot(self):
        now = self.now()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT id AS request_id, source,text,reply_to,reply_token,attempts,created,dot_context
                FROM route_requests WHERE target='dot' AND state='queued' AND deadline>?
                AND next_attempt<=? ORDER BY created,rowid LIMIT 1""", (now, now)).fetchone()
            if row is None:
                return None
            # A process may stop after its POST reached ChatGPT. Resend the same ID after a lease.
            attempts = row["attempts"] + 1
            db.execute("UPDATE route_requests SET attempts=?,next_attempt=? WHERE id=?",
                       (attempts, now + 30, row["request_id"]))
            job = {**dict(row), "attempts": attempts}
            context = job.pop("dot_context")
            if row["reply_to"]:
                if context is None:
                    prior = db.execute("SELECT text,reply FROM route_requests WHERE id=?", (row["reply_to"],)).fetchone()
                    previous = {key: value for key, value in dict(prior).items() if value is not None}
                    db.execute("UPDATE route_requests SET dot_context=? WHERE id=?",
                               (json.dumps(previous, ensure_ascii=False), row["request_id"]))
                else:
                    previous = json.loads(context)
                job["previous"] = previous
            return job

    def dot_delivery(self, request_id, outcome):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = self.now()
            row = db.execute("SELECT attempts,state,deadline FROM route_requests WHERE id=? AND target='dot'",
                             (request_id,)).fetchone()
            if not row or not row["attempts"] or row["state"] != "queued":
                return
            if row["deadline"] <= now:
                db.execute("UPDATE route_requests SET state='expired' WHERE id=?", (request_id,))
                return
            if outcome == "accepted":
                db.execute("UPDATE route_requests SET state='delivered',delivered_at=?,deadline=? WHERE id=?",
                           (now, now + self.reply_seconds, request_id))
            elif outcome == "offline":
                db.execute("UPDATE route_requests SET attempts=attempts-1,next_attempt=? WHERE id=?",
                           (now, request_id))
            elif outcome == "retry" and row["attempts"] < 5:
                db.execute("UPDATE route_requests SET next_attempt=? WHERE id=?",
                           (now + 2 ** row["attempts"], request_id))
            else:
                db.execute("UPDATE route_requests SET state='delivery_failed',error='dot_delivery_failed' WHERE id=?",
                           (request_id,))
        LOG.info("dot_delivery request=%s outcome=%s", request_id, outcome)

    def answer_dot(self, request_id, reply_token, reply):
        if not identifier(request_id) or not identifier(reply_token) or not valid_text(reply):
            raise Rejected("invalid_reply", 400)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM route_requests WHERE id=? AND target='dot'", (request_id,)).fetchone()
            if not row or not row["attempts"] or not secrets.compare_digest(row["reply_token"], reply_token):
                raise Rejected("invalid_reply_authorization", 403)
            duplicate = row["state"] == "answered"
            if duplicate and row["reply"] != reply:
                raise Rejected("reply_already_saved")
            if not duplicate:
                now = self.now()
                if row["state"] not in PENDING or row["deadline"] <= now:
                    raise Rejected("request_closed")
                updated = db.execute("""
                    UPDATE route_requests SET state='answered',reply=?,kind='answer',error=NULL
                    WHERE id=? AND state IN ('queued','delivered') AND deadline>?
                """, (reply, request_id, now))
                if not updated.rowcount:
                    raise Rejected("request_closed")
        LOG.info("dot_answered request=%s duplicate=%s", request_id, duplicate)
        return {"request_id": request_id, "state": "answered", "duplicate": duplicate}

    def dispatch_grok(self):
        now = self.now()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT q.*,parent.grok_id AS grok_parent FROM route_requests q
                LEFT JOIN route_requests parent ON parent.id=q.reply_to
                WHERE q.target='grok' AND (q.state='handoff' OR (q.state='queued' AND q.deadline>?
                AND q.next_attempt<=? AND (q.reply_to IS NULL OR parent.state='forwarded')))
                ORDER BY q.state!='handoff',q.created,q.rowid LIMIT 1""", (now, now)).fetchone()
            if row is None:
                return
            db.execute("UPDATE route_requests SET state='handoff' WHERE id=?", (row["id"],))
        try:
            # The backend request ID is allocated at intake. A crash across the two
            # ledgers can only repeat an idempotent Grok submission.
            if row["deadline"] > self.now():
                self.grok.submit(row["grok_id"], row["text"], row["grok_parent"])
            else:
                # Reconcile a previous handoff after expiry without creating fresh work.
                self.grok_view(row["grok_id"])
        except Rejected as error:
            fresh = self.now()
            with closing(self.connect()) as db, db:
                if error.status == 429:
                    db.execute("UPDATE route_requests SET state='queued',next_attempt=? WHERE id=? AND state='handoff'",
                               (fresh + 2, row["id"]))
                else:
                    state = "expired" if row["deadline"] <= fresh and error.status == 404 else "delivery_failed"
                    db.execute("UPDATE route_requests SET state=?,error=? WHERE id=? AND state='handoff'",
                               (state, error.code, row["id"]))
            LOG.warning("grok_handoff request=%s error=%s", row["id"], error.code)
            return
        with closing(self.connect()) as db, db:
            # A submit that crosses the original deadline must not grant a new reply
            # window. Otherwise a poll can observe expired and later observe answered.
            if row["deadline"] <= self.now():
                db.execute("UPDATE route_requests SET state='forwarded' WHERE id=? AND state='handoff'",
                           (row["id"],))
            else:
                db.execute("UPDATE route_requests SET state='forwarded',deadline=? WHERE id=? AND state='handoff'",
                           (row["deadline"] + self.delivery_seconds + self.reply_seconds, row["id"]))
        LOG.info("grok_handoff request=%s grok_request=%s", row["id"], row["grok_id"])
        self.notify()

    def grok_sources(self, request_ids):
        placeholders = ",".join("?" for _ in request_ids)
        with closing(self.connect()) as db:
            rows = db.execute(f"SELECT grok_id,source FROM route_requests WHERE grok_id IN ({placeholders})",
                              request_ids).fetchall()
        return {row["grok_id"]: row["source"] for row in rows}

    def health(self):
        with closing(self.connect()) as db:
            rows = db.execute("""SELECT target,count(*) AS queued,min(created) AS oldest
                FROM route_requests WHERE state IN ('queued','handoff') AND deadline>? GROUP BY target""", (self.now(),)).fetchall()
        return {row["target"]: {"queued": row["queued"], "oldest_seconds": int(max(0, self.now() - row["oldest"]))}
                for row in rows}
