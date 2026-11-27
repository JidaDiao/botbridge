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
ROUTES = {"muse": {"dot", "grok"}, "dot": {"grok", "muse"}, "grok": {"dot", "muse"}}
PENDING = {"queued", "delivered"}
MAX_WAIT = 8
MUSE_CLAIM_LEASE_SECONDS = 75
MUSE_REPLY_DELIVERY_SECONDS = 3600
MUSE_REPLY_WATCH_SECONDS = 7 * 24 * 3600
MUSE_MAX_ATTEMPTS = 20
SCHEMA = """
CREATE TABLE IF NOT EXISTS route_binding (
    slot INTEGER PRIMARY KEY CHECK (slot = 1), name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS route_requests (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL,
    text TEXT NOT NULL, reply_to TEXT REFERENCES route_requests(id),
    state TEXT NOT NULL DEFAULT 'queued', reply TEXT, kind TEXT, error TEXT,
    grok_id TEXT UNIQUE, reply_token TEXT, dot_context TEXT, attempts INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL, next_attempt REAL NOT NULL, deadline REAL NOT NULL, delivered_at REAL,
    muse_push INTEGER NOT NULL DEFAULT 0, reply_request_id TEXT, muse_reply_queued INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS route_queue ON route_requests (target, state, created);
CREATE TABLE IF NOT EXISTS muse_outbox (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    request_id TEXT NOT NULL,
    source TEXT NOT NULL,
    reply_kind TEXT,
    text TEXT NOT NULL,
    reply_to TEXT,
    grok_id TEXT,
    grok_result_id TEXT,
    grok_acked INTEGER NOT NULL DEFAULT 0,
    session_id TEXT,
    state TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    offline_attempts INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL,
    next_attempt REAL NOT NULL,
    deadline REAL NOT NULL,
    delivered_at REAL,
    muse_message_id TEXT,
    last_error TEXT,
    UNIQUE(kind, request_id)
);
CREATE INDEX IF NOT EXISTS muse_outbox_queue ON muse_outbox (state, next_attempt, created);
CREATE TABLE IF NOT EXISTS muse_status (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    last_error TEXT,
    last_error_at REAL,
    last_delivered_at REAL,
    enabled INTEGER,
    socket_path TEXT,
    session_id TEXT
);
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
                 wait_slots=None, muse_enabled=False, muse_session_id=None, muse_socket=None):
        self.database = database
        self.grok = grok_ledger
        self.grok_view = grok_view or (lambda request_id: self.grok.view(request_id, status={}))
        self.notify = notify
        self.now = now
        self.delivery_seconds = delivery_seconds
        self.reply_seconds = reply_seconds
        self.queue_limit = queue_limit
        self.wait_slots = wait_slots
        self.muse_enabled = bool(muse_enabled)
        self.muse_session_id = muse_session_id if self.muse_enabled else None
        self.muse_socket = str(muse_socket) if (self.muse_enabled and muse_socket is not None) else None
        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            columns = {row[1] for row in db.execute("PRAGMA table_info(route_requests)")}
            if "muse_push" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN muse_push INTEGER NOT NULL DEFAULT 0")
            if "reply_request_id" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN reply_request_id TEXT")
            if "muse_reply_queued" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN muse_reply_queued INTEGER NOT NULL DEFAULT 0")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS route_reply_request_id
                ON route_requests (reply_request_id) WHERE reply_request_id IS NOT NULL""")
            outbox_columns = {row[1] for row in db.execute("PRAGMA table_info(muse_outbox)")}
            if "grok_acked" not in outbox_columns:
                db.execute("ALTER TABLE muse_outbox ADD COLUMN grok_acked INTEGER NOT NULL DEFAULT 0")
            if "session_id" not in outbox_columns:
                db.execute("ALTER TABLE muse_outbox ADD COLUMN session_id TEXT")
            if "offline_attempts" not in outbox_columns:
                db.execute("ALTER TABLE muse_outbox ADD COLUMN offline_attempts INTEGER NOT NULL DEFAULT 0")
            status_columns = {row[1] for row in db.execute("PRAGMA table_info(muse_status)")}
            if "enabled" not in status_columns:
                db.execute("ALTER TABLE muse_status ADD COLUMN enabled INTEGER")
            if "socket_path" not in status_columns:
                db.execute("ALTER TABLE muse_status ADD COLUMN socket_path TEXT")
            if "session_id" not in status_columns:
                db.execute("ALTER TABLE muse_status ADD COLUMN session_id TEXT")
            if binding is not None:
                bound = json.dumps(binding, ensure_ascii=False)
                db.execute("INSERT OR IGNORE INTO route_binding VALUES (1, ?)", (bound,))
                if db.execute("SELECT name FROM route_binding WHERE slot=1").fetchone()[0] != bound:
                    raise Rejected("route_binding_mismatch")
            previous = db.execute("SELECT session_id FROM muse_status WHERE slot=1").fetchone()
            prior_session = previous["session_id"] if previous else None
            # Prevent queued outbox messages from a previous side chat from leaking
            # into a newly rebound Muse session_id.
            if self.muse_enabled and self.muse_session_id and prior_session and prior_session != self.muse_session_id:
                stale_requests = [row["request_id"] for row in db.execute("""
                    SELECT request_id FROM muse_outbox
                    WHERE kind='request' AND state='queued'
                      AND (session_id IS NULL OR session_id!=?)
                """, (self.muse_session_id,)).fetchall()]
                db.execute("""UPDATE muse_outbox
                    SET state='failed', last_error='session_id_changed'
                    WHERE state='queued' AND (session_id IS NULL OR session_id!=?)""",
                    (self.muse_session_id,))
                for req_id in stale_requests:
                    db.execute("""UPDATE route_requests
                        SET state='delivery_failed', error='session_id_changed'
                        WHERE id=? AND state='queued'""", (req_id,))
            db.execute("""INSERT INTO muse_status (slot, enabled, socket_path, session_id)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(slot) DO UPDATE SET
                    enabled=excluded.enabled,
                    socket_path=excluded.socket_path,
                    session_id=coalesce(excluded.session_id, muse_status.session_id)""",
                (1 if self.muse_enabled else 0, self.muse_socket, self.muse_session_id))

    def allowed_targets(self, source):
        targets = set(ROUTES.get(source, set()))
        if not self.muse_enabled:
            targets.discard("muse")
        return targets

    def connect(self):
        db = sqlite3.connect(self.database, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def _queue_muse_outbox(self, db, *, kind, request_id, source, text, now, deadline,
                           reply_kind=None, reply_to=None, grok_id=None, grok_result_id=None):
        db.execute("""INSERT OR IGNORE INTO muse_outbox
            (id, kind, request_id, source, reply_kind, text, reply_to, grok_id, grok_result_id,
             session_id, created, next_attempt, deadline)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            secrets.token_hex(16), kind, request_id, source, reply_kind, text, reply_to,
            grok_id, grok_result_id, self.muse_session_id, now, now, deadline,
        ))

    def _reply_deadline(self, now):
        return now + max(self.delivery_seconds, MUSE_REPLY_DELIVERY_SECONDS)

    def _answer_inbound_muse(self, db, parent, target, request_id, text, now):
        if parent["source"] != target:
            raise Rejected("reply_target_mismatch", 409)
        if parent["state"] == "answered":
            if parent["reply_request_id"] == request_id and parent["reply"] == text:
                return {"request_id": request_id, "reply_to": parent["id"],
                        "state": "reply_saved", "duplicate": True}
            raise Rejected("reply_already_saved", 409)
        if db.execute("SELECT 1 FROM route_requests WHERE id=? OR reply_request_id=?",
                      (request_id, request_id)).fetchone():
            raise Rejected("request_id_conflict", 409)
        if parent["state"] == "delivered":
            # Delivered inbound Muse requests do not expire waiting for a reply.
            updated = db.execute("""
                UPDATE route_requests
                SET state='answered', reply=?, kind='answer', error=NULL, reply_request_id=?
                WHERE id=? AND state='delivered'
            """, (text, request_id, parent["id"]))
        elif parent["state"] == "queued":
            if not parent["attempts"]:
                raise Rejected("request_not_delivered", 409)
            if parent["deadline"] <= now:
                raise Rejected("request_closed", 409)
            updated = db.execute("""
                UPDATE route_requests
                SET state='answered', reply=?, kind='answer', error=NULL, reply_request_id=?
                WHERE id=? AND state='queued' AND deadline>?
            """, (text, request_id, parent["id"], now))
        else:
            raise Rejected("request_closed", 409)
        if not updated.rowcount:
            raise Rejected("request_closed", 409)
        # If Muse already received and answered the inbound request before outbox
        # confirmation was persisted, do not redeliver the request prompt.
        db.execute("""
            UPDATE muse_outbox SET state='delivered', delivered_at=coalesce(delivered_at, ?)
            WHERE kind='request' AND request_id=? AND state='queued'
        """, (now, parent["id"]))
        LOG.info("muse_reply_saved request=%s reply_to=%s target=%s", request_id, parent["id"], target)
        return {"request_id": request_id, "reply_to": parent["id"],
                "state": "reply_saved", "duplicate": False}

    def submit(self, source, target, request_id, text, reply_to=None):
        if not isinstance(target, str) or target not in self.allowed_targets(source):
            raise Rejected("route_not_allowed", 403)
        if not identifier(request_id) or not valid_text(text) or (reply_to is not None and not identifier(reply_to)):
            raise Rejected("invalid_request", 400)
        now = self.now()
        muse_push = 0
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if source == "muse" and reply_to is not None:
                parent = db.execute("SELECT * FROM route_requests WHERE id=?", (reply_to,)).fetchone()
                if parent is not None and parent["target"] == "muse":
                    return self._answer_inbound_muse(db, parent, target, request_id, text, now)
            if db.execute("SELECT 1 FROM route_requests WHERE reply_request_id=?", (request_id,)).fetchone():
                raise Rejected("request_id_conflict")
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
                # Async delivered items (target='muse' or muse_push=1) wait indefinitely for
                # replies and must not consume outbound delivery queue capacity.
                count = db.execute("""SELECT count(*) FROM route_requests
                    WHERE target=? AND deadline>? AND (
                        state IN ('queued','handoff')
                        OR (state='delivered' AND target!='muse' AND muse_push=0)
                    )""", (target, now)).fetchone()[0]
                if count >= self.queue_limit:
                    raise Rejected("queue_full", 429)
                muse_push = 1 if (source == "muse" and self.muse_enabled) else 0
                db.execute("""INSERT INTO route_requests
                    (id,source,target,text,reply_to,grok_id,reply_token,created,next_attempt,deadline,muse_push)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)""", (
                    request_id, source, target, text, reply_to,
                    secrets.token_hex(16) if target == "grok" else None,
                    secrets.token_hex(16) if target == "dot" else None,
                    now, now, now + self.delivery_seconds, muse_push,
                ))
                if target == "muse":
                    self._queue_muse_outbox(
                        db, kind="request", request_id=request_id, source=source,
                        text=text, reply_to=reply_to, now=now, deadline=now + self.delivery_seconds,
                    )
        if not row:
            LOG.info("route_queued request=%s source=%s target=%s muse_push=%s",
                     request_id, source, target, bool(muse_push))
            response = {"request_id": request_id, "state": "queued"}
            if muse_push:
                response["delivery"] = "muse_gadget"
            return response
        return {**self.snapshot(row), "duplicate": True}

    def _muse_delivery_state(self, request_id):
        with closing(self.connect()) as db:
            row = db.execute("""SELECT state, deadline FROM muse_outbox
                WHERE request_id=? AND kind IN ('reply','notice')
                ORDER BY kind='notice', created DESC LIMIT 1""", (request_id,)).fetchone()
        if not row:
            return None
        if row["state"] == "queued" and row["deadline"] <= self.now():
            return "failed"
        return row["state"]

    def snapshot(self, row):
        state = row["state"]
        result = {"request_id": row["id"], "state": state}
        observed_at = self.now()
        push_only = bool(row["source"] == "muse" and row["muse_push"] and self.muse_enabled)
        if state in ("handoff", "forwarded"):
            try:
                legacy = self.grok_view(row["grok_id"])
            except Rejected as error:
                if state != "handoff" or error.status != 404:
                    raise
                projected = {**result, "state": "queued" if row["deadline"] > observed_at else "expired"}
                return self._project_muse_push(projected, row["id"]) if push_only else projected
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
                # Async Muse SDK requests accept replies regardless of reply-window deadline.
                saved = legacy.get("saved")
                if not row["muse_push"] and (type(saved) not in (int, float) or saved >= deadline):
                    projected = {**result, "state": "expired"}
                else:
                    projected = {**result, "state": "answered", "reply": legacy["text"], "kind": legacy["kind"]}
                return self._project_muse_push(projected, row["id"]) if push_only else projected
            if row["muse_push"]:
                if phase == "queued" and pending:
                    projected = {**result, "state": "queued"}
                elif phase in ("waiting", "check_due", "idle_no_reply", "work_unknown"):
                    projected = {**result, "state": "delivered"}
                elif phase in ("queued", "delivery_expired"):
                    projected = {**result, "state": "expired", "error": phase}
                else:
                    projected = {**result, "state": "delivery_failed", "error": phase}
                return self._project_muse_push(projected, row["id"]) if push_only else projected
            if phase in ("queued", "waiting", "check_due") and pending:
                return {**result, "state": "queued" if phase == "queued" else "delivered"}
            if phase in ("queued", "waiting", "check_due", "delivery_expired", "idle_no_reply"):
                return {**result, "state": "expired", "error": phase}
            return {**result, "state": "delivery_failed", "error": phase}
        if state == "answered":
            result.update(reply=row["reply"], kind=row["kind"])
        elif state in PENDING and row["deadline"] <= observed_at and not (
            state == "delivered" and (row["target"] == "muse" or row["muse_push"])
        ):
            result.update(state="expired")
        if row["error"]:
            result["error"] = row["error"]
        return self._project_muse_push(result, row["id"]) if push_only else result

    def _project_muse_push(self, result, request_id):
        outbox_state = self._muse_delivery_state(request_id)
        # Strict mutual exclusion while SDK push is active/succeeded.
        # Only expose `reply` over recover/GET as a fallback once SDK push terminally failed.
        if outbox_state == "failed":
            projected = dict(result)
        else:
            projected = {key: value for key, value in result.items() if key != "reply"}
        projected["delivery"] = "muse_gadget"
        if outbox_state is not None:
            projected["muse_delivery"] = outbox_state
        return projected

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
                row = db.execute("SELECT * FROM route_requests WHERE id=? AND source=?",
                                 (request_id, source)).fetchone()
                if row is None and source == "muse":
                    reply_row = db.execute(
                        "SELECT id FROM route_requests WHERE target='muse' AND reply_request_id=?",
                        (request_id,),
                    ).fetchone()
                    if reply_row is not None:
                        return {"request_id": request_id, "reply_to": reply_row["id"], "state": "reply_saved"}
            if row is None:
                raise Rejected("request_not_found", 404)
            result = self.snapshot(row)
            remaining = end - time.monotonic()
            if result.get("delivery") == "muse_gadget" or result["state"] not in PENDING or remaining <= 0:
                return result
            time.sleep(min(0.25, remaining))

    def maintenance(self):
        now = self.now()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.muse_enabled:
                # Only notify on undelivered Dot requests that missed their delivery window;
                # delivered async requests stay open for late replies without timeout nags.
                expiring_dot = db.execute("""SELECT id FROM route_requests
                    WHERE source='muse' AND target='dot' AND muse_push=1
                    AND state='queued' AND deadline<=?""", (now,)).fetchall()
                for row in expiring_dot:
                    self._queue_muse_outbox(
                        db, kind="notice", request_id=row["id"], source="dot",
                        reply_kind="expired",
                        text="原委托在有效期内未能投递给 Dot（订阅可能离线），请按需重试。",
                        now=now, deadline=self._reply_deadline(now),
                    )
            expired = db.execute("""UPDATE route_requests SET state='expired'
                WHERE deadline<=?
                  AND (state='queued' OR (state='delivered' AND target!='muse' AND muse_push=0))""",
                (now,)).rowcount
            expired_outbox = db.execute("""UPDATE muse_outbox
                SET state='failed', last_error=coalesce(last_error, 'delivery_expired')
                WHERE state='queued' AND deadline<=?""", (now,)).rowcount
            if expired_outbox:
                self._record_muse_error(db, "delivery_expired", now)
        if expired:
            LOG.warning("route_expired count=%s", expired)
        if expired_outbox:
            LOG.warning("muse_outbox_expired count=%s", expired_outbox)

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
            row = db.execute("SELECT source,muse_push,attempts,state,deadline FROM route_requests WHERE id=? AND target='dot'",
                             (request_id,)).fetchone()
            if not row or not row["attempts"] or row["state"] != "queued":
                return
            if row["deadline"] <= now:
                db.execute("UPDATE route_requests SET state='expired' WHERE id=?", (request_id,))
                if self.muse_enabled and row["source"] == "muse" and row["muse_push"]:
                    self._queue_muse_outbox(
                        db, kind="notice", request_id=request_id, source="dot", reply_kind="expired",
                        text="原委托在有效期内未能投递给 Dot（订阅可能离线），请按需重试。",
                        now=now, deadline=self._reply_deadline(now),
                    )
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
                if self.muse_enabled and row["source"] == "muse" and row["muse_push"]:
                    self._queue_muse_outbox(
                        db, kind="notice", request_id=request_id, source="dot", reply_kind="failed",
                        text="原委托未能送达 Dot（原因：dot_delivery_failed），请按需重试。",
                        now=now, deadline=self._reply_deadline(now),
                    )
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
                push_to_muse = bool(self.muse_enabled and row["source"] == "muse" and row["muse_push"])
                async_delivered = bool(
                    row["source"] == "muse" and row["muse_push"]
                    and row["state"] in ("delivered", "expired") and row["delivered_at"] is not None
                )
                on_time = row["state"] in PENDING and row["deadline"] > now
                if not on_time and not async_delivered:
                    raise Rejected("request_closed")
                if on_time:
                    updated = db.execute("""
                        UPDATE route_requests SET state='answered',reply=?,kind='answer',error=NULL,
                               muse_reply_queued=CASE WHEN ? THEN 1 ELSE muse_reply_queued END
                        WHERE id=? AND state IN ('queued','delivered') AND deadline>?
                    """, (reply, 1 if push_to_muse else 0, request_id, now))
                else:
                    updated = db.execute("""
                        UPDATE route_requests SET state='answered',reply=?,kind='answer',error=NULL,
                               muse_reply_queued=CASE WHEN ? THEN 1 ELSE muse_reply_queued END
                        WHERE id=? AND state IN ('delivered','expired') AND reply IS NULL
                    """, (reply, 1 if push_to_muse else 0, request_id))
                if not updated.rowcount:
                    raise Rejected("request_closed")
                if push_to_muse:
                    self._queue_muse_outbox(
                        db, kind="reply", request_id=request_id, source="dot",
                        reply_kind="answer", text=reply, now=now, deadline=self._reply_deadline(now),
                    )
        LOG.info("dot_answered request=%s duplicate=%s", request_id, duplicate)
        return {"request_id": request_id, "state": "answered", "duplicate": duplicate}

    def _reconcile_grok_acks(self):
        with closing(self.connect()) as db:
            rows = db.execute("""SELECT id, grok_id, grok_result_id FROM muse_outbox
                WHERE kind='reply' AND state='delivered' AND grok_acked=0
                  AND grok_id IS NOT NULL AND grok_result_id IS NOT NULL
                ORDER BY delivered_at, rowid LIMIT 32""").fetchall()
        for row in rows:
            try:
                self.grok.acknowledge(row["grok_id"], row["grok_result_id"], delivered_kind="muse_gadget")
            except (Rejected, sqlite3.Error):
                LOG.warning("muse_grok_ack_failed grok_request=%s", row["grok_id"])
                continue
            with closing(self.connect()) as db, db:
                db.execute("UPDATE muse_outbox SET grok_acked=1 WHERE id=?", (row["id"],))

    def sync_grok_muse_replies(self, *, grok_id=None):
        if not self.muse_enabled:
            return 0
        now = self.now()
        with closing(self.connect()) as db:
            if grok_id is not None:
                rows = db.execute("""SELECT * FROM route_requests
                    WHERE grok_id=? AND source='muse' AND target='grok' AND muse_push=1
                      AND muse_reply_queued=0 AND state IN ('handoff','forwarded')""",
                    (grok_id,)).fetchall()
            else:
                rows = db.execute("""SELECT * FROM route_requests
                    WHERE source='muse' AND target='grok' AND muse_push=1
                      AND muse_reply_queued=0 AND state IN ('handoff','forwarded')
                      AND created>?
                    ORDER BY created, rowid""", (now - MUSE_REPLY_WATCH_SECONDS,)).fetchall()
        queued = 0
        for row in rows:
            try:
                legacy = self.grok.peek(row["grok_id"])
            except Rejected as error:
                if error.status == 404:
                    continue
                LOG.warning("muse_grok_peek_failed request=%s error=%s", row["id"], error.code)
                continue
            now = self.now()
            if legacy["result_id"]:
                raw_kind = legacy["kind"] or "answer"
                with closing(self.connect()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    updated = db.execute("""UPDATE route_requests
                        SET state='answered', reply=?, kind=?, error=NULL, muse_reply_queued=1
                        WHERE id=? AND muse_reply_queued=0""",
                        (legacy["text"], raw_kind, row["id"]))
                    if updated.rowcount:
                        self._queue_muse_outbox(
                            db, kind="reply", request_id=row["id"], source="grok",
                            reply_kind=raw_kind, text=legacy["text"],
                            grok_id=row["grok_id"], grok_result_id=legacy["result_id"],
                            now=now, deadline=self._reply_deadline(now),
                        )
                        queued += 1
                continue
            # Notify only on genuine delivery failure so Muse isn't spammed while Grok is still working.
            failure = None
            failure_state = "delivery_failed"
            failure_reply_kind = "failed"
            if legacy["wait_end"] in ("wake_not_sent", "webhook_rejected"):
                failure = legacy["wait_end"]
            elif legacy["phase"] == "rejected":
                failure = "webhook_rejected"
            elif legacy["phase"] == "released" and legacy["claim"] is None:
                failure = "delivery_expired" if legacy["accepted"] is None else "work_ended_no_reply"
                if failure == "delivery_expired":
                    failure_state = "expired"
                    failure_reply_kind = "expired"
            elif (legacy["accepted"] is None and legacy["phase"] not in ("active", "sending", "unknown")
                  and legacy["submitted"] + self.grok.delivery_seconds <= now):
                failure = "delivery_expired"
                failure_state = "expired"
                failure_reply_kind = "expired"
            if failure is not None:
                with closing(self.connect()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    updated = db.execute("""UPDATE route_requests
                        SET state=?, error=?, muse_reply_queued=1
                        WHERE id=? AND muse_reply_queued=0""",
                        (failure_state, failure, row["id"]))
                    if updated.rowcount:
                        self._queue_muse_outbox(
                            db, kind="notice", request_id=row["id"], source="grok",
                            reply_kind=failure_reply_kind,
                            text=f"原委托未能送达 Grok Bot（原因：{failure}），请按需重试。",
                            now=now, deadline=self._reply_deadline(now),
                        )
                        queued += 1
        if grok_id is None:
            self._reconcile_grok_acks()
        return queued

    def claim_muse(self, *, session_id=None):
        now = self.now()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if session_id is not None:
                row = db.execute("""SELECT * FROM muse_outbox
                    WHERE state='queued' AND deadline>? AND next_attempt<=?
                      AND (session_id IS NULL OR session_id=?)
                    ORDER BY created, rowid LIMIT 1""", (now, now, session_id)).fetchone()
            else:
                row = db.execute("""SELECT * FROM muse_outbox
                    WHERE state='queued' AND deadline>? AND next_attempt<=?
                    ORDER BY created, rowid LIMIT 1""", (now, now)).fetchone()
            if row is None:
                return None
            attempts = row["attempts"] + 1
            db.execute("UPDATE muse_outbox SET attempts=?, next_attempt=? WHERE id=?",
                       (attempts, now + MUSE_CLAIM_LEASE_SECONDS, row["id"]))
            if row["kind"] == "request":
                db.execute("UPDATE route_requests SET attempts=attempts+1 WHERE id=?", (row["request_id"],))
            return {**dict(row), "attempts": attempts}

    @staticmethod
    def _record_muse_error(db, error, now):
        db.execute("""INSERT INTO muse_status (slot, last_error, last_error_at)
            VALUES (1, ?, ?)
            ON CONFLICT(slot) DO UPDATE SET last_error=excluded.last_error, last_error_at=excluded.last_error_at""",
            (error, now))

    @staticmethod
    def _record_muse_delivered(db, now):
        db.execute("""INSERT INTO muse_status (slot, last_delivered_at)
            VALUES (1, ?)
            ON CONFLICT(slot) DO UPDATE SET last_delivered_at=excluded.last_delivered_at""",
            (now,))

    def muse_delivery(self, outbox_id, outcome, *, message_id=None, error=None):
        ack_target = None
        effective = outcome
        effective_error = error
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = self.now()
            row = db.execute("SELECT * FROM muse_outbox WHERE id=?", (outbox_id,)).fetchone()
            if not row or not row["attempts"] or row["state"] != "queued":
                return None, None
            if row["kind"] == "request" and row["deadline"] <= now:
                reason = error or "delivery_expired"
                db.execute("UPDATE muse_outbox SET state='failed', last_error=? WHERE id=?",
                           (reason, outbox_id))
                db.execute("""UPDATE route_requests SET state='expired'
                    WHERE id=? AND state='queued'""", (row["request_id"],))
                self._record_muse_error(db, reason, now)
                return "failed", reason
            if outcome == "accepted":
                db.execute("""UPDATE muse_outbox
                    SET state='delivered', delivered_at=?, muse_message_id=?, last_error=NULL, offline_attempts=0
                    WHERE id=?""", (now, message_id, outbox_id))
                self._record_muse_delivered(db, now)
                if row["kind"] == "request":
                    db.execute("""UPDATE route_requests
                        SET state='delivered', delivered_at=?
                        WHERE id=? AND state='queued' AND deadline>?""",
                        (now, row["request_id"], now))
                elif row["kind"] == "reply" and row["grok_id"] and row["grok_result_id"]:
                    ack_target = (outbox_id, row["grok_id"], row["grok_result_id"])
            elif outcome == "offline" and row["deadline"] > now:
                offline_attempts = row["offline_attempts"] + 1
                delay = min(15, 2 ** min(offline_attempts, 4))
                reason = error or "offline"
                db.execute("""UPDATE muse_outbox
                    SET attempts=max(0, attempts-1), offline_attempts=?, next_attempt=?, last_error=?
                    WHERE id=?""", (offline_attempts, now + delay, reason, outbox_id))
                if row["kind"] == "request":
                    db.execute("UPDATE route_requests SET attempts=max(0, attempts-1) WHERE id=?",
                               (row["request_id"],))
                self._record_muse_error(db, reason, now)
                effective, effective_error = "offline", reason
            elif outcome == "retry" and row["attempts"] < MUSE_MAX_ATTEMPTS and row["deadline"] > now:
                delay = min(30, 2 ** min(row["attempts"], 5))
                reason = error or "retry"
                db.execute("""UPDATE muse_outbox
                    SET offline_attempts=0, next_attempt=?, last_error=?
                    WHERE id=?""", (now + delay, reason, outbox_id))
                self._record_muse_error(db, reason, now)
                effective, effective_error = "retry", reason
            else:
                reason = error or ("delivery_expired" if row["deadline"] <= now else "muse_delivery_failed")
                db.execute("UPDATE muse_outbox SET state='failed', last_error=? WHERE id=?",
                           (reason, outbox_id))
                self._record_muse_error(db, reason, now)
                if row["kind"] == "request":
                    db.execute("""UPDATE route_requests
                        SET state='delivery_failed', error='muse_delivery_failed'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                effective, effective_error = "failed", reason
        if ack_target is not None:
            target_outbox_id, target_grok_id, target_result_id = ack_target
            try:
                self.grok.acknowledge(target_grok_id, target_result_id, delivered_kind="muse_gadget")
            except (Rejected, sqlite3.Error):
                LOG.warning("muse_grok_ack_failed grok_request=%s", target_grok_id)
            else:
                with closing(self.connect()) as db, db:
                    db.execute("UPDATE muse_outbox SET grok_acked=1 WHERE id=?", (target_outbox_id,))
        return effective, effective_error

    def muse_queue_health(self):
        now = self.now()
        with closing(self.connect()) as db:
            queue = db.execute("""SELECT count(*) AS queued, min(created) AS oldest
                FROM muse_outbox WHERE state='queued' AND deadline>?""", (now,)).fetchone()
            status = db.execute("SELECT last_error, last_error_at, last_delivered_at FROM muse_status WHERE slot=1").fetchone()
        return {
            "queued": queue["queued"],
            "oldest_seconds": int(max(0, now - queue["oldest"])) if queue["oldest"] is not None else None,
            "last_error": status["last_error"] if status else None,
            "last_error_at": status["last_error_at"] if status else None,
            "last_delivered_at": status["last_delivered_at"] if status else None,
        }

    def dispatch_grok(self):
        now = self.now()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT q.*,parent.grok_id AS grok_parent FROM route_requests q
                LEFT JOIN route_requests parent ON parent.id=q.reply_to
                WHERE q.target='grok' AND (q.state='handoff' OR (q.state='queued' AND q.deadline>?
                AND q.next_attempt<=? AND (q.reply_to IS NULL OR parent.state IN ('forwarded','answered'))))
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
                    if self.muse_enabled and row["source"] == "muse" and row["muse_push"]:
                        self._queue_muse_outbox(
                            db, kind="notice", request_id=row["id"], source="grok",
                            reply_kind="expired" if state == "expired" else "failed",
                            text=f"原委托未能转交 Grok Bot（原因：{error.code}），请按需重试。",
                            now=fresh, deadline=self._reply_deadline(fresh),
                        )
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
        now = self.now()
        with closing(self.connect()) as db:
            rows = db.execute("""SELECT target,count(*) AS queued,min(created) AS oldest
                FROM route_requests WHERE target IN ('dot','grok') AND state IN ('queued','handoff') AND deadline>?
                GROUP BY target""", (now,)).fetchall()
            queues = {row["target"]: {"queued": row["queued"], "oldest_seconds": int(max(0, now - row["oldest"]))}
                      for row in rows}
            if self.muse_enabled:
                muse = db.execute("""SELECT count(*) AS queued, min(created) AS oldest
                    FROM muse_outbox WHERE state='queued' AND deadline>?""", (now,)).fetchone()
                if muse["queued"]:
                    queues["muse"] = {"queued": muse["queued"], "oldest_seconds": int(max(0, now - muse["oldest"]))}
        return queues
