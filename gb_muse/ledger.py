"""Durable facts and transition boundaries for one configured chat and Bot."""

import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path


# Allow a long poll and the client's three transport attempts to complete.
MUSE_WAIT_LEASE_SECONDS = 90
HELPER_IDLE_SECONDS = 600
MAX_WAKE_ATTEMPTS = 3


class Rejected(Exception):
    def __init__(self, code, status=409):
        super().__init__(code)
        self.code = code
        self.status = status


LIVE_RUN_INDEX = """
CREATE UNIQUE INDEX IF NOT EXISTS one_live_run
    ON runs((1)) WHERE phase IN ('sending', 'unknown', 'accepted', 'active')
"""


SCHEMA = """
CREATE TABLE IF NOT EXISTS binding (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    chat TEXT NOT NULL, bot TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS wait_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    delivery_seconds REAL NOT NULL, reply_seconds REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, secret TEXT NOT NULL,
    phase TEXT NOT NULL, first_id TEXT, platform_id TEXT,
    owner TEXT, wait_tracking_since REAL,
    last_activity REAL, muse_idle_closed_at REAL,
    wake_attempts INTEGER NOT NULL DEFAULT 0, retry_at REAL,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY, body TEXT NOT NULL, reply_to TEXT REFERENCES requests(id),
    submitted REAL NOT NULL, wake TEXT NOT NULL REFERENCES runs(id),
    accepted REAL, claim TEXT,
    check_after REAL, wait_end TEXT,
    delivered REAL, delivered_kind TEXT
);
CREATE INDEX IF NOT EXISTS requests_wake ON requests(wake, submitted);
CREATE TABLE IF NOT EXISTS muse_waits (
    id TEXT PRIMARY KEY, request TEXT NOT NULL, wait_until REAL,
    ended INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS muse_waits_until ON muse_waits(wait_until);
CREATE TABLE IF NOT EXISTS pulls (
    op TEXT PRIMARY KEY, wake TEXT NOT NULL REFERENCES runs(id)
);
CREATE TABLE IF NOT EXISTS results (
    id TEXT PRIMARY KEY, request TEXT NOT NULL UNIQUE REFERENCES requests(id),
    kind TEXT NOT NULL, body TEXT NOT NULL, saved REAL NOT NULL,
    reuses TEXT REFERENCES requests(id)
);
"""


class Ledger:
    def __init__(self, path, chat, bot, *, reply_seconds=600, delivery_seconds=600,
                 status_age=30, queue_limit=64, now=time.time, muse_session_id=None):
        self.path = Path(path)
        self.now = now
        self.reply_seconds = reply_seconds
        self.delivery_seconds = delivery_seconds
        self.status_age = status_age
        self.queue_limit = queue_limit
        self.muse_session_id = muse_session_id
        with self.transaction(write=False) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
        with self.transaction() as db:
            db.execute("INSERT OR IGNORE INTO binding VALUES (1, ?, ?)", (chat, bot))
            old = db.execute("SELECT chat, bot FROM binding").fetchone()
            if tuple(old) != (chat, bot):
                raise Rejected("database_binding_mismatch")
            # Out-of-process, read-only dashboards use the same thresholds as this bridge.
            db.execute("INSERT OR REPLACE INTO wait_policy VALUES (1,?,?)", (delivery_seconds, reply_seconds))
            index = db.execute("SELECT sql FROM sqlite_master WHERE name='one_live_run'").fetchone()
            if index and "'closing'" in index["sql"]:
                # Closing runs can still answer, but no longer own the new-work slot.
                db.execute("DROP INDEX one_live_run")
            db.execute(LIVE_RUN_INDEX)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(runs)")}
            if "wait_tracking_since" not in columns:
                # Keep the legacy clock column for older bridge versions reading the same ledger.
                db.execute("ALTER TABLE runs ADD COLUMN wait_tracking_since REAL")
                db.execute("""
                    UPDATE runs SET wait_tracking_since=? WHERE phase NOT IN ('released','rejected')
                """, (self.now(),))
            if "last_activity" not in columns:
                db.execute("ALTER TABLE runs ADD COLUMN last_activity REAL")
                # The old ledger does not reliably timestamp new claims. Give live runs a full interval.
                db.execute("UPDATE runs SET last_activity=? WHERE phase='active'", (self.now(),))
            if "muse_idle_closed_at" not in columns:
                db.execute("ALTER TABLE runs ADD COLUMN muse_idle_closed_at REAL")
            if "wake_attempts" not in columns:
                db.execute("ALTER TABLE runs ADD COLUMN wake_attempts INTEGER NOT NULL DEFAULT 0")
            if "retry_at" not in columns:
                db.execute("ALTER TABLE runs ADD COLUMN retry_at REAL")

    @contextmanager
    def transaction(self, write=True):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            if write:
                db.commit()
        finally:
            db.close()

    def recover(self):
        with self.transaction() as db:
            # A sending record may already have reached Grok. Its helper can still register.
            db.execute("UPDATE runs SET phase='unknown' WHERE phase='sending'")
            # Older bridges could strand follow-ups on a closed or rejected wake.
            stranded = db.execute("""
                SELECT id, first_id FROM runs w WHERE phase IN ('closing','released','rejected') AND EXISTS (
                    SELECT 1 FROM requests r WHERE r.wake=w.id AND r.claim IS NULL AND r.id!=w.first_id
                ) ORDER BY created, id
            """).fetchall()
            for run in stranded:
                self.move_unclaimed(db, run)

    def submit(self, request_id, body, reply_to, wait_id=None):
        with self.transaction() as db:
            old = db.execute("SELECT body, reply_to, wait_end FROM requests WHERE id=?", (request_id,)).fetchone()
            if old:
                if (old["body"], old["reply_to"]) != (body, reply_to):
                    raise Rejected("request_id_conflict")
                self.record_wait(db, request_id, wait_id, finished=old["wait_end"] is not None)
                return {"request_id": request_id, "state": "accepted", "duplicate": True}
            if reply_to:
                self.request(db, reply_to)
            count = db.execute("""
                SELECT count(*) FROM requests r JOIN runs w ON w.id=r.wake
                LEFT JOIN results a ON a.request=r.id
                WHERE w.phase NOT IN ('closing', 'released', 'rejected') AND a.id IS NULL
            """).fetchone()[0]
            if count >= self.queue_limit:
                raise Rejected("queue_full", 429)
            run = db.execute("""
                SELECT id FROM runs WHERE phase IN ('queued','sending','unknown','accepted','active')
                ORDER BY created LIMIT 1
            """).fetchone()
            now = self.now()
            if run:
                wake = run["id"]
            else:
                wake = secrets.token_hex(16)
                db.execute("""
                    INSERT INTO runs (id,secret,phase,first_id,created) VALUES (?,?,'queued',?,?)
                """, (wake, secrets.token_urlsafe(32), request_id, now))
            db.execute("""
                INSERT INTO requests (id,body,reply_to,submitted,wake) VALUES (?,?,?,?,?)
            """, (request_id, body, reply_to, now, wake))
            self.note_activity(db, wake, now)
            db.execute("UPDATE runs SET muse_idle_closed_at=NULL WHERE id=?", (wake,))
            self.record_wait(db, request_id, wait_id)
        return {"request_id": request_id, "state": "accepted", "duplicate": False}

    @staticmethod
    def note_activity(db, wake, now):
        db.execute("UPDATE runs SET last_activity=max(coalesce(last_activity,created),?) WHERE id=? AND phase='active'",
                   (now, wake))

    @staticmethod
    def wait_record(db, request_id, wait_id):
        row = db.execute("SELECT * FROM muse_waits WHERE id=?", (wait_id,)).fetchone()
        if row and row["request"] != request_id:
            raise Rejected("wait_id_conflict")
        return row

    def record_wait(self, db, request_id, wait_id, *, finished=False):
        # Older clients renew one lease per request because they send no invocation ID.
        wait_id = wait_id or "legacy:" + request_id
        row = self.wait_record(db, request_id, wait_id)
        if finished or (row and row["ended"]):
            return
        deadline = self.now() + MUSE_WAIT_LEASE_SECONDS
        if row:
            db.execute("UPDATE muse_waits SET wait_until=max(wait_until,?) WHERE id=?", (deadline, wait_id))
        else:
            db.execute("INSERT INTO muse_waits (id,request,wait_until) VALUES (?,?,?)",
                       (wait_id, request_id, deadline))

    def watch_wait(self, request_id, wait_id):
        with self.transaction() as db:
            request = db.execute("SELECT wait_end FROM requests WHERE id=?", (request_id,)).fetchone()
            if request is None:
                raise Rejected("request_not_found", 404)
            self.record_wait(db, request_id, wait_id, finished=request["wait_end"] is not None)

    def end_wait(self, request_id, wait_id):
        with self.transaction() as db:
            row = self.wait_record(db, request_id, wait_id)
            if row is None:
                # Cleanup can beat a delayed submit after a transport error.
                db.execute("INSERT INTO muse_waits (id,request,ended) VALUES (?,?,1)", (wait_id, request_id))
            elif not row["ended"]:
                now = self.now()
                db.execute("UPDATE muse_waits SET wait_until=?,ended=1 WHERE id=?", (now, wait_id))
                request = db.execute("SELECT wake FROM requests WHERE id=?", (request_id,)).fetchone()
                if request:
                    self.note_activity(db, request["wake"], now)
        return {"state": "ended"}

    def next_wake(self):
        with self.transaction(write=False) as db:
            if db.execute("SELECT 1 FROM runs WHERE phase IN ('sending','unknown','accepted','active') LIMIT 1").fetchone():
                return None
            ready = db.execute("""
                SELECT 1 FROM runs w
                JOIN requests r ON r.id=w.first_id WHERE w.phase='queued'
                AND (w.retry_at IS NULL OR w.retry_at<=:now)
                AND NOT EXISTS (SELECT 1 FROM runs WHERE phase='rejected' AND retry_at>:now)
                LIMIT 1
            """, {"now": self.now()}).fetchone()
            if not ready:
                return None
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM runs WHERE phase IN ('sending','unknown','accepted','active')").fetchone():
                return None
            run = db.execute("""
                SELECT w.id,w.secret,r.id AS request_id,r.body,r.reply_to FROM runs w
                JOIN requests r ON r.id=w.first_id WHERE w.phase='queued'
                AND (w.retry_at IS NULL OR w.retry_at<=:now)
                AND NOT EXISTS (SELECT 1 FROM runs WHERE phase='rejected' AND retry_at>:now)
                ORDER BY w.created LIMIT 1
            """, {"now": self.now()}).fetchone()
            if run:
                db.execute("UPDATE runs SET phase='sending',wake_attempts=wake_attempts+1,retry_at=NULL WHERE id=?",
                           (run["id"],))
                return dict(run)
            return None

    def wake_outcome(self, wake, phase, platform_id=None, *, retry_after=0):
        with self.transaction() as db:
            run = db.execute("SELECT id,phase,first_id,wake_attempts FROM runs WHERE id=?", (wake,)).fetchone()
            if run["phase"] not in ("sending", "unknown", "active"):
                return run["phase"]
            if run["phase"] == "active":
                # Receipt by the helper is stronger than an inconclusive HTTP response.
                if platform_id:
                    db.execute("UPDATE runs SET platform_id=? WHERE id=?", (platform_id, wake))
            else:
                if phase in ("not_sent", "rate_limited"):
                    delay = max(retry_after, 5 * 2 ** min(run["wake_attempts"] - 1, MAX_WAKE_ATTEMPTS))
                    if run["wake_attempts"] < MAX_WAKE_ATTEMPTS and delay <= self.delivery_seconds:
                        db.execute("UPDATE runs SET phase='queued',retry_at=? WHERE id=?", (self.now() + delay, wake))
                        return "queued"
                    if phase == "not_sent":
                        db.execute("UPDATE requests SET wait_end=coalesce(wait_end,'wake_not_sent') WHERE id=?",
                                   (run["first_id"],))
                    elif retry_after:
                        # A successor uses the same Webhook and shares its Retry-After.
                        db.execute("UPDATE runs SET retry_at=? WHERE id=?", (self.now() + retry_after, wake))
                    phase = "rejected"
                db.execute("UPDATE runs SET phase=?,platform_id=? WHERE id=?", (phase, platform_id, wake))
                if phase == "rejected":
                    self.move_unclaimed(db, run)
            if phase == "accepted":
                db.execute("UPDATE requests SET accepted=coalesce(accepted,?) WHERE id=?",
                           (self.now(), run["first_id"]))
            return "active" if run["phase"] == "active" else phase

    @staticmethod
    def request(db, request_id):
        row = db.execute("""
            SELECT r.*,w.phase,w.platform_id,a.id AS result_id,a.kind,a.body AS answer,a.saved,a.reuses
            FROM requests r JOIN runs w ON w.id=r.wake LEFT JOIN results a ON a.request=r.id
            WHERE r.id=?
        """, (request_id,)).fetchone()
        if not row:
            raise Rejected("request_not_found", 404)
        return row

    @staticmethod
    def auth_run(db, wake, token, owner, *, register=False):
        row = db.execute("SELECT * FROM runs WHERE id=?", (wake,)).fetchone()
        if not row or not secrets.compare_digest(row["secret"], token):
            raise Rejected("invalid_run_credential", 401)
        if row["owner"] == owner:
            return row
        if not register or row["owner"] is not None or row["phase"] not in ("sending", "unknown", "accepted"):
            raise Rejected("helper_ownership_conflict", 403)
        db.execute("UPDATE runs SET owner=?,phase='active' WHERE id=?", (owner, wake))
        return row

    def pull(self, wake, token, owner, operation, limit):
        with self.transaction(write=False) as db:
            run = db.execute("SELECT * FROM runs WHERE id=?", (wake,)).fetchone()
            if not run or not secrets.compare_digest(run["secret"], token):
                raise Rejected("invalid_run_credential", 401)
            if run["owner"] is not None and run["owner"] != owner:
                raise Rejected("helper_ownership_conflict", 403)
            if run["owner"] == owner:
                prior = db.execute("SELECT wake FROM pulls WHERE op=?", (operation,)).fetchone()
                if prior and prior["wake"] != wake:
                    raise Rejected("pull_id_conflict")
                if not prior:
                    if run["phase"] in ("released", "closing", "rejected"):
                        return {"state": "closed"}
                    has_pending = db.execute(
                        "SELECT 1 FROM requests WHERE wake=? AND claim IS NULL LIMIT 1",
                        (wake,),
                    ).fetchone()
                    if not has_pending:
                        return {"state": "pending"}
        with self.transaction() as db:
            run = self.auth_run(db, wake, token, owner, register=True)
            prior = db.execute("SELECT wake FROM pulls WHERE op=?", (operation,)).fetchone()
            if prior and prior["wake"] != wake:
                raise Rejected("pull_id_conflict")
            if not prior and run["phase"] in ("released", "closing", "rejected"):
                return {"state": "closed"}
            if not prior:
                rows = db.execute("""
                    SELECT id FROM requests WHERE wake=? AND claim IS NULL ORDER BY submitted, rowid LIMIT ?
                """, (wake, limit)).fetchall()
                if not rows:
                    return {"state": "pending"}
                now = self.now()
                db.execute("INSERT INTO pulls VALUES (?,?)", (operation, wake))
                db.executemany("UPDATE requests SET claim=?,accepted=coalesce(accepted,?) WHERE id=?",
                               ((operation, now, row["id"]) for row in rows))
                self.note_activity(db, wake, now)
            rows = db.execute("""
                SELECT r.id AS request_id,r.body AS text,r.reply_to,a.body AS original_result,
                       a.kind AS original_kind
                FROM requests r LEFT JOIN results a ON a.request=r.reply_to
                WHERE r.claim=? AND r.wake=? ORDER BY r.submitted,r.rowid
            """, (operation, wake)).fetchall()
            # Explicitly linked follow-ups remain ordinary work, with access to any saved answer.
            return {"state": "ready", "operation": operation, "messages": [dict(row) for row in rows]}

    def answer(self, wake, token, owner, result_id, request_id, kind, body, reuses):
        with self.transaction() as db:
            run = self.auth_run(db, wake, token, owner)
            request = self.request(db, request_id)
            if request["wake"] != wake or request["claim"] is None:
                raise Rejected("request_not_claimed_by_run", 403)
            if request["result_id"]:
                if (request["result_id"], request["kind"], request["answer"], request["reuses"]) != (
                    result_id, kind, body, reuses
                ):
                    raise Rejected("result_conflict")
                return {"state": "saved", "duplicate": True, "result_id": result_id}
            # Closing stops new claims. Results already in flight still belong to
            # the old generation and must survive the handoff.
            if run["phase"] not in ("active", "closing", "released"):
                raise Rejected("run_closed")
            if db.execute("SELECT 1 FROM results WHERE id=?", (result_id,)).fetchone():
                raise Rejected("result_id_conflict")
            if reuses:
                original = self.request(db, reuses)
                if (request["reply_to"] != reuses
                        or (original["answer"], original["kind"]) != (body, kind)):
                    raise Rejected("invalid_reused_result")
            now = self.now()
            db.execute("INSERT INTO results VALUES (?,?,?,?,?,?)", (result_id, request_id, kind, body, now, reuses))
            self.note_activity(db, wake, now)
            return {"state": "saved", "duplicate": False, "result_id": result_id}

    @staticmethod
    def result(row):
        return {"state": "result", "request_id": row["id"], "result_id": row["result_id"],
                "kind": row["kind"], "text": row["answer"], "saved": row["saved"]}

    def _decide_view(self, row, request_id, *, recovery=False, status=None):
        if row["result_id"] and (recovery or not row["wait_end"]):
            return ("return", self.result(row))
        if row["wait_end"]:
            return ("return", {"state": row["wait_end"], "request_id": request_id})
        if row["phase"] == "active":
            if row["accepted"] is None:
                return ("return", {"state": "queued", "request_id": request_id, "wake_state": row["phase"]})
            return ("return", {"state": "waiting", "request_id": request_id})
        now = self.now()
        if row["phase"] == "rejected":
            end = "webhook_rejected"
        elif row["phase"] == "released" and row["accepted"] is None:
            end = "delivery_expired"
        elif row["accepted"] is None:
            if now < row["submitted"] + self.delivery_seconds:
                return ("return", {"state": "queued", "request_id": request_id, "wake_state": row["phase"]})
            end = "delivery_unknown" if row["phase"] in ("sending", "unknown") else "delivery_expired"
        else:
            due = row["check_after"] or row["accepted"] + self.reply_seconds
            if now < due:
                return ("return", {"state": "waiting", "request_id": request_id})
            if row["phase"] == "released":
                end = "work_ended_no_reply"
            elif status is None:
                return ("return", {"state": "check_due", "request_id": request_id,
                                   "wake": row["wake"], "platform_id": row["platform_id"]})
            else:
                work = self.trusted(status, row["wake"], row["platform_id"], request_id)
                if work and work.get("state") == "working":
                    return ("write_check_after", now + self.status_age)
                end = "work_ended_no_reply" if work and work.get("state") == "ended" else "work_unknown"
        return ("write_end", end)

    def view(self, request_id, *, recovery=False, status=None):
        with self.transaction(write=False) as db:
            row = self.request(db, request_id)
            action, value = self._decide_view(row, request_id, recovery=recovery, status=status)
            if action == "return":
                return value
        with self.transaction() as db:
            row = self.request(db, request_id)
            action, value = self._decide_view(row, request_id, recovery=recovery, status=status)
            if action == "return":
                return value
            if action == "write_check_after":
                db.execute("UPDATE requests SET check_after=? WHERE id=?", (value, request_id))
                return {"state": "waiting", "request_id": request_id, "extended": True}
            db.execute("UPDATE requests SET wait_end=? WHERE id=?", (value, request_id))
            return {"state": value, "request_id": request_id}

    def peek(self, request_id):
        with self.transaction(write=False) as db:
            row = self.request(db, request_id)
            return {
                "request_id": row["id"],
                "phase": row["phase"],
                "claim": row["claim"],
                "accepted": row["accepted"],
                "wait_end": row["wait_end"],
                "result_id": row["result_id"],
                "kind": row["kind"],
                "text": row["answer"],
                "saved": row["saved"],
                "delivered": row["delivered"],
                "submitted": row["submitted"],
            }

    def acknowledge(self, request_id, result_id, *, delivered_kind="stdout"):
        with self.transaction() as db:
            row = self.request(db, request_id)
            if not row["result_id"] or row["result_id"] != result_id:
                raise Rejected("result_not_available")
            now = self.now()
            db.execute("""
                UPDATE requests
                SET delivered=coalesce(delivered,?),
                    delivered_kind=CASE
                        WHEN delivered_kind IS NULL OR delivered_kind='followup' THEN ?
                        ELSE delivered_kind
                    END
                WHERE id=?
            """, (now, delivered_kind, request_id))
            if row["delivered"] is None:
                self.note_activity(db, row["wake"], now)
            if row["reuses"]:
                db.execute("""
                    UPDATE requests SET delivered=coalesce(delivered,?),delivered_kind=coalesce(delivered_kind,'followup')
                    WHERE id=?
                """, (now, row["reuses"]))
            return {"state": "acknowledged"}

    def fresh(self, observed):
        return type(observed) in (int, float) and 0 <= self.now() - observed <= self.status_age

    def trusted(self, status, wake, platform_id, request_id=None):
        if not isinstance(status, dict) or not platform_id:
            return None
        if (not self.fresh(status.get("observed_at"))
                or status.get("wake_id") != wake or status.get("platform_id") != platform_id
                or status.get("request_id") != request_id):
            return None
        return status

    def live_run(self):
        with self.transaction(write=False) as db:
            row = db.execute("""
                SELECT id AS wake_id,platform_id,phase FROM runs
                WHERE phase IN ('active','accepted','unknown','closing')
                ORDER BY phase='closing', created DESC, id LIMIT 1
            """).fetchone()
            return dict(row) if row else None

    def advance_idle_run(self):
        cutoff = self.now() - HELPER_IDLE_SECONDS
        with self.transaction(write=False) as db:
            candidate = db.execute("""
                SELECT 1 FROM runs WHERE phase='active'
                AND coalesce(muse_idle_closed_at,last_activity,created) <= ?
                LIMIT 1
            """, (cutoff,)).fetchone()
            if not candidate:
                return False
        with self.transaction() as db:
            now = self.now()
            # Submission and idle transitions share the same transaction boundary.
            run = db.execute("""
                SELECT id, first_id, muse_idle_closed_at FROM runs WHERE phase='active'
                AND coalesce(muse_idle_closed_at,last_activity,created) <= ?
            """, (now - HELPER_IDLE_SECONDS,)).fetchone()
            if not run:
                return False
            wake = run["id"]
            if run["muse_idle_closed_at"] is None:
                ended = db.execute("""
                    UPDATE requests SET wait_end='idle_no_reply' WHERE wake=? AND wait_end IS NULL
                    AND NOT EXISTS (SELECT 1 FROM results WHERE request=requests.id)
                    AND EXISTS (SELECT 1 FROM muse_waits WHERE request=requests.id AND ended=0 AND wait_until>?)
                """, (wake, now)).rowcount
                if ended:
                    db.execute("""
                        UPDATE muse_waits SET ended=1,wait_until=? WHERE ended=0 AND request IN (
                            SELECT id FROM requests WHERE wake=? AND wait_end='idle_no_reply'
                        )
                    """, (now, wake))
                    db.execute("UPDATE runs SET muse_idle_closed_at=? WHERE id=?", (now, wake))
                    return True
            # Closing a wait does not cancel work accepted but never offered to a helper.
            db.execute("""
                UPDATE requests SET wait_end='idle_no_reply' WHERE wake=? AND wait_end IS NULL
                AND NOT EXISTS (SELECT 1 FROM results WHERE request=requests.id)
            """, (wake,))
            db.execute("UPDATE runs SET phase='closing',muse_idle_closed_at=coalesce(muse_idle_closed_at,?) WHERE id=?",
                       (now, wake))
            self.move_unclaimed(db, run)
            return True

    def settle_run(self, wake, status):
        with self.transaction() as db:
            run = db.execute("SELECT * FROM runs WHERE id=?", (wake,)).fetchone()
            if not run or run["phase"] in ("queued", "released", "rejected", "sending"):
                return
            proof = self.trusted(status, wake, run["platform_id"])
            if proof and proof.get("grok") == "exited":
                db.execute("UPDATE runs SET phase='released' WHERE id=?", (wake,))
                self.move_unclaimed(db, run)

    def move_unclaimed(self, db, run):
        # The first request may already have been seen in the Webhook payload.
        pending = db.execute("""
            SELECT id FROM requests WHERE wake=? AND claim IS NULL AND id!=?
            ORDER BY submitted,rowid
        """, (run["id"], run["first_id"])).fetchall()
        if not pending:
            return
        successor = db.execute("""
            SELECT id,phase,wake_attempts FROM runs WHERE phase IN ('queued','sending','unknown','accepted','active')
            ORDER BY phase='queued',created,id LIMIT 1
        """).fetchone()
        if successor:
            new_id = successor["id"]
        else:
            new_id = secrets.token_hex(16)
            db.execute("""
                INSERT INTO runs(id,secret,phase,first_id,created) VALUES (?,?,'queued',?,?)
            """, (new_id, secrets.token_urlsafe(32), pending[0]["id"], self.now()))
        db.executemany("UPDATE requests SET wake=? WHERE id=?", ((new_id, row["id"]) for row in pending))
        if successor and successor["phase"] == "queued" and not successor["wake_attempts"]:
            # The queued Webhook has not been sent, so its first request can change.
            db.execute("""
                UPDATE runs SET first_id=(
                    SELECT id FROM requests WHERE wake=? ORDER BY submitted,rowid LIMIT 1
                ) WHERE id=?
            """, (new_id, new_id))
