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
GROK_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
NON_TEXT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
ROUTES = {"muse": {"dot", "grok"}, "dot": {"grok", "muse"}, "grok": {"dot", "muse"}}
BUILTIN_AGENTS = ("muse", "grok", "dot")
BUILTIN_LABELS = {"muse": "Muse", "grok": "Grok Bot", "dot": "Dot"}
PEER_ID_RE = re.compile(r"[a-z][a-z0-9_-]{1,31}")
RESERVED_PEER_IDS = frozenset({
    "muse", "grok", "dot", "all", "system", "bridge", "health", "files", "inbox", "requests",
})
MAX_PEERS = 16
MAX_PREVIEW_CHARS = 500
MAX_LIST_SCAN = 500
PEER_LABEL_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\[\]]")
PENDING = {"queued", "delivered"}
MAX_WAIT = 8
MUSE_CLAIM_LEASE_SECONDS = 75
MUSE_REPLY_DELIVERY_SECONDS = 3600
MUSE_REPLY_WATCH_SECONDS = 7 * 24 * 3600
MUSE_MAX_ATTEMPTS = 20
GROK_CLAIM_LEASE_SECONDS = 90
GROK_RECONCILE_LEASE_SECONDS = 30
GROK_REPLY_DELIVERY_SECONDS = 3600
GROK_MAX_ATTEMPTS = 20
DOT_REPLY_LEASE_SECONDS = 30
DOT_REPLY_DELIVERY_SECONDS = 3600
DOT_REPLY_WATCH_SECONDS = 7 * 24 * 3600
DOT_REPLY_MAX_ATTEMPTS = 10
DOT_ERROR_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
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
    muse_push INTEGER NOT NULL DEFAULT 0, reply_request_id TEXT, muse_reply_queued INTEGER NOT NULL DEFAULT 0,
    grok_push INTEGER NOT NULL DEFAULT 0, grok_reply_queued INTEGER NOT NULL DEFAULT 0,
    grok_cli_delivery INTEGER NOT NULL DEFAULT 0, grok_target TEXT,
    dot_reply_queued INTEGER NOT NULL DEFAULT 0,
    dot_inflight_until REAL,
    attachments TEXT,
    reply_attachments TEXT
);
CREATE INDEX IF NOT EXISTS route_queue ON route_requests (target, state, created);
CREATE INDEX IF NOT EXISTS route_source_created ON route_requests (source, created DESC);
CREATE TABLE IF NOT EXISTS dot_outbox (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    target TEXT NOT NULL,
    state TEXT NOT NULL,
    reply TEXT,
    reply_kind TEXT,
    error TEXT,
    grok_id TEXT,
    grok_result_id TEXT,
    grok_acked INTEGER NOT NULL DEFAULT 0,
    delivery_state TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL,
    next_attempt REAL NOT NULL,
    deadline REAL NOT NULL,
    delivered_at REAL,
    attachments TEXT
);
CREATE INDEX IF NOT EXISTS dot_outbox_queue ON dot_outbox (delivery_state, next_attempt, created);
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
    attachments TEXT,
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
CREATE TABLE IF NOT EXISTS grok_outbox (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    request_id TEXT NOT NULL,
    source TEXT NOT NULL,
    reply_kind TEXT,
    text TEXT NOT NULL,
    reply_to TEXT,
    target TEXT,
    state TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    offline_attempts INTEGER NOT NULL DEFAULT 0,
    reconcile_attempts INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL,
    next_attempt REAL NOT NULL,
    deadline REAL NOT NULL,
    delivered_at REAL,
    grok_message_id TEXT,
    last_error TEXT,
    attachments TEXT,
    UNIQUE(kind, request_id)
);
CREATE INDEX IF NOT EXISTS grok_outbox_queue ON grok_outbox (state, next_attempt, created);
CREATE TABLE IF NOT EXISTS grok_cli_status (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    last_error TEXT,
    last_error_at REAL,
    last_delivered_at REAL,
    enabled INTEGER,
    target TEXT,
    command TEXT,
    probe_connected INTEGER,
    probe_bot_name TEXT,
    probe_error TEXT,
    probe_at REAL
);
"""


def identifier(value):
    return isinstance(value, str) and ID.fullmatch(value) is not None


def _same_grok_target(left, right):
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if GROK_UUID.fullmatch(left) and GROK_UUID.fullmatch(right):
        return left.lower() == right.lower()
    return left == right


def valid_text(value):
    if not isinstance(value, str) or not value.strip() or NON_TEXT.search(value):
        return False
    try:
        return len(value.encode("utf-8")) <= 32 * 1024
    except UnicodeError:
        return False


def normalize_attachments(value):
    if value is None:
        return None
    if not isinstance(value, list):
        raise Rejected("invalid_attachments", 400)
    if not value:
        return None
    if len(value) > 8:
        raise Rejected("invalid_attachments", 400)
    deduped = []
    seen = set()
    for item in value:
        if not identifier(item):
            raise Rejected("invalid_attachments", 400)
        if item not in seen:
            seen.add(item)
            deduped.append(item)
    return deduped


def _decode_attachments_json(raw):
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, list) and parsed else None


def _preview_text(value, limit=MAX_PREVIEW_CHARS):
    if len(value) <= limit:
        return value, False
    return value[:limit], True


def _normalize_peers(peers):
    if not peers:
        return {}
    if not isinstance(peers, dict) or len(peers) > MAX_PEERS:
        raise ValueError("invalid_peers")
    normalized = {}
    for peer_id in sorted(peers):
        if not isinstance(peer_id, str) or PEER_ID_RE.fullmatch(peer_id) is None or peer_id in RESERVED_PEER_IDS:
            raise ValueError("invalid_peer_name")
        meta = peers[peer_id]
        label = meta.get("label") if isinstance(meta, dict) else None
        if label is not None:
            if (not isinstance(label, str)
                    or PEER_LABEL_CONTROL.search(label) is not None
                    or not 1 <= len(label.strip()) <= 40):
                raise ValueError("invalid_peer_label")
            clean_label = label.strip()
        else:
            clean_label = peer_id
        normalized[peer_id] = {"label": clean_label}
    return normalized


class Router:
    def __init__(self, database, grok_ledger, notify, *, now=time.time, binding=None,
                 grok_view=None, delivery_seconds=600, reply_seconds=600, queue_limit=64,
                 wait_slots=None, muse_enabled=False, muse_session_id=None, muse_socket=None,
                 grok_cli_enabled=False, grok_cli_target=None, grok_cli_command=None,
                 file_store=None, peers=None, stop=None, changed=None, wake=None):
        self.database = database
        self.grok = grok_ledger
        self.grok_view = grok_view or (lambda request_id: self.grok.view(request_id, status={}))
        self.notify = notify
        self.stop = stop
        self.changed = changed
        self.wake = wake
        self.now = now
        self.delivery_seconds = delivery_seconds
        self.reply_seconds = reply_seconds
        self.queue_limit = queue_limit
        self.wait_slots = wait_slots
        self.file_store = file_store
        self.muse_enabled = bool(muse_enabled)
        self.muse_session_id = muse_session_id if self.muse_enabled else None
        self.muse_socket = str(muse_socket) if (self.muse_enabled and muse_socket is not None) else None
        self.grok_cli_enabled = bool(grok_cli_enabled)
        self.grok_cli_target = grok_cli_target if self.grok_cli_enabled else None
        self.grok_cli_command = str(grok_cli_command) if (self.grok_cli_enabled and grok_cli_command is not None) else None
        self.peers = _normalize_peers(peers)
        self.peer_labels = {peer_id: meta["label"] for peer_id, meta in self.peers.items()}
        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            # Run binding validation and schema/backfill migrations inside one explicit
            # transaction so DDL and one-shot backfills commit or roll back atomically.
            db.execute("BEGIN IMMEDIATE")
            if binding is not None:
                bound = json.dumps(binding, ensure_ascii=False)
                existing_binding = db.execute("SELECT name FROM route_binding WHERE slot=1").fetchone()
                if existing_binding is not None and existing_binding[0] != bound:
                    raise Rejected("route_binding_mismatch")
                db.execute("INSERT OR IGNORE INTO route_binding VALUES (1, ?)", (bound,))
                if db.execute("SELECT name FROM route_binding WHERE slot=1").fetchone()[0] != bound:
                    raise Rejected("route_binding_mismatch")
            columns = {row[1] for row in db.execute("PRAGMA table_info(route_requests)")}
            if "muse_push" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN muse_push INTEGER NOT NULL DEFAULT 0")
            if "reply_request_id" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN reply_request_id TEXT")
            if "muse_reply_queued" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN muse_reply_queued INTEGER NOT NULL DEFAULT 0")
            if "grok_push" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN grok_push INTEGER NOT NULL DEFAULT 0")
            if "grok_reply_queued" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN grok_reply_queued INTEGER NOT NULL DEFAULT 0")
            if "grok_cli_delivery" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN grok_cli_delivery INTEGER NOT NULL DEFAULT 0")
            if "grok_target" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN grok_target TEXT")
            if "dot_reply_queued" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN dot_reply_queued INTEGER NOT NULL DEFAULT 0")
                # Pre-existing completed/forwarded Dot requests predate async reply events;
                # mark them synced so upgrading never floods Dot with historical replies.
                db.execute("""UPDATE route_requests SET dot_reply_queued=1
                    WHERE source='dot'
                      AND state IN ('handoff','forwarded','answered','expired','delivery_failed')""")
            if "dot_inflight_until" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN dot_inflight_until REAL")
            if "attachments" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN attachments TEXT")
            if "reply_attachments" not in columns:
                db.execute("ALTER TABLE route_requests ADD COLUMN reply_attachments TEXT")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS route_reply_request_id
                ON route_requests (reply_request_id) WHERE reply_request_id IS NOT NULL""")
            db.execute("CREATE INDEX IF NOT EXISTS route_source_created ON route_requests (source, created DESC)")
            outbox_columns = {row[1] for row in db.execute("PRAGMA table_info(muse_outbox)")}
            if "grok_acked" not in outbox_columns:
                db.execute("ALTER TABLE muse_outbox ADD COLUMN grok_acked INTEGER NOT NULL DEFAULT 0")
            if "session_id" not in outbox_columns:
                db.execute("ALTER TABLE muse_outbox ADD COLUMN session_id TEXT")
            if "offline_attempts" not in outbox_columns:
                db.execute("ALTER TABLE muse_outbox ADD COLUMN offline_attempts INTEGER NOT NULL DEFAULT 0")
            if "attachments" not in outbox_columns:
                db.execute("ALTER TABLE muse_outbox ADD COLUMN attachments TEXT")
            dot_outbox_columns = {row[1] for row in db.execute("PRAGMA table_info(dot_outbox)")}
            if "attachments" not in dot_outbox_columns:
                db.execute("ALTER TABLE dot_outbox ADD COLUMN attachments TEXT")
            status_columns = {row[1] for row in db.execute("PRAGMA table_info(muse_status)")}
            if "enabled" not in status_columns:
                db.execute("ALTER TABLE muse_status ADD COLUMN enabled INTEGER")
            if "socket_path" not in status_columns:
                db.execute("ALTER TABLE muse_status ADD COLUMN socket_path TEXT")
            if "session_id" not in status_columns:
                db.execute("ALTER TABLE muse_status ADD COLUMN session_id TEXT")
            grok_outbox_columns = {row[1] for row in db.execute("PRAGMA table_info(grok_outbox)")}
            if "reconcile_attempts" not in grok_outbox_columns:
                db.execute("ALTER TABLE grok_outbox ADD COLUMN reconcile_attempts INTEGER NOT NULL DEFAULT 0")
            if "offline_attempts" not in grok_outbox_columns:
                db.execute("ALTER TABLE grok_outbox ADD COLUMN offline_attempts INTEGER NOT NULL DEFAULT 0")
            if "attachments" not in grok_outbox_columns:
                db.execute("ALTER TABLE grok_outbox ADD COLUMN attachments TEXT")
            grok_status_columns = {row[1] for row in db.execute("PRAGMA table_info(grok_cli_status)")}
            for col_name, col_type in (
                ("enabled", "INTEGER"),
                ("target", "TEXT"),
                ("command", "TEXT"),
                ("probe_connected", "INTEGER"),
                ("probe_bot_name", "TEXT"),
                ("probe_error", "TEXT"),
                ("probe_at", "REAL"),
            ):
                if col_name not in grok_status_columns:
                    db.execute(f"ALTER TABLE grok_cli_status ADD COLUMN {col_name} {col_type}")
            now = self.now()
            prev_grok = db.execute("SELECT target FROM grok_cli_status WHERE slot=1").fetchone()
            prior_target = prev_grok["target"] if prev_grok else None
            if prior_target:
                # Backfill legacy Grok CLI requests created before grok_target existed so
                # switching targets can never route old replies to a newly bound bot.
                db.execute("""UPDATE route_requests SET grok_target=?
                    WHERE source='grok' AND grok_push=1 AND grok_target IS NULL""", (prior_target,))
            if self.grok_cli_enabled and self.grok_cli_target and prior_target and not _same_grok_target(prior_target, self.grok_cli_target):
                pending_for_rebind = db.execute("""
                    SELECT id, kind, request_id, source, target FROM grok_outbox
                    WHERE state IN ('queued','sending','uncertain')
                """).fetchall()
                for item in pending_for_rebind:
                    if item["target"] is not None and _same_grok_target(item["target"], self.grok_cli_target):
                        continue
                    db.execute("""UPDATE grok_outbox
                        SET state='failed', last_error='target_changed'
                        WHERE id=?""", (item["id"],))
                    if item["kind"] != "request":
                        continue
                    updated = db.execute("""UPDATE route_requests
                        SET state='delivery_failed', error='target_changed'
                        WHERE id=? AND state='queued'""", (item["request_id"],))
                    if updated.rowcount:
                        self._notify_muse_grok_cli_failure(
                            db, item, reply_kind="failed",
                            text="原委托未能送达 Grok Bot（原因：target_changed），请按需重试。",
                            now=now,
                        )
                        self._notify_dot_failure(
                            db, request_id=item["request_id"], source=item["source"],
                            target="grok", state="delivery_failed", error="target_changed", now=now,
                        )
            if self.grok_cli_enabled:
                # Any in-flight sending row left by a crashed/restarted process may already have
                # reached Grok; move it to read-only thread reconciliation instead of resending.
                db.execute("""UPDATE grok_outbox
                    SET state='uncertain', reconcile_attempts=0, next_attempt=?,
                        last_error=coalesce(last_error, 'send_interrupted')
                    WHERE state='sending'""", (now,))
            else:
                # When falling back to Webhook+Helper, seamlessly hand over never-attempted
                # CLI requests to legacy handoff, but never duplicate already-attempted ones.
                pending_grok = db.execute("""
                    SELECT id, kind, request_id, source, state, attempts FROM grok_outbox
                    WHERE state IN ('queued','sending','uncertain')
                """).fetchall()
                for item in pending_grok:
                    db.execute("""UPDATE grok_outbox SET state='failed', last_error='grok_cli_disabled'
                        WHERE id=?""", (item["id"],))
                    if item["kind"] != "request":
                        continue
                    if item["state"] == "queued" and item["attempts"] == 0:
                        handed_over = db.execute("""UPDATE route_requests
                            SET grok_cli_delivery=0, grok_id=coalesce(grok_id, ?)
                            WHERE id=? AND state='queued' AND grok_cli_delivery=1 AND deadline>?""",
                            (secrets.token_hex(16), item["request_id"], now))
                        if not handed_over.rowcount:
                            expired_upd = db.execute("""UPDATE route_requests
                                SET state='expired'
                                WHERE id=? AND state='queued' AND deadline<=?""",
                                (item["request_id"], now))
                            if expired_upd.rowcount:
                                self._notify_muse_grok_cli_failure(
                                    db, item, reply_kind="expired",
                                    text="原委托在有效期内未能投递给 Grok Bot，请按需重试。",
                                    now=now,
                                )
                                self._notify_dot_failure(
                                    db, request_id=item["request_id"], source=item["source"],
                                    target="grok", state="expired", error="delivery_expired", now=now,
                                )
                    else:
                        updated = db.execute("""UPDATE route_requests
                            SET state='delivery_failed', error='grok_cli_disabled'
                            WHERE id=? AND state='queued'""", (item["request_id"],))
                        if updated.rowcount:
                            self._notify_muse_grok_cli_failure(
                                db, item, reply_kind="failed",
                                text="原委托投递中断（Grok CLI 模式已关闭），请按需重试。",
                                now=now,
                            )
                            self._notify_dot_failure(
                                db, request_id=item["request_id"], source=item["source"],
                                target="grok", state="delivery_failed", error="grok_cli_disabled", now=now,
                            )
            # Clear previous process probe results on startup so dashboard waits for a fresh probe.
            db.execute("""INSERT INTO grok_cli_status
                (slot, enabled, target, command, probe_connected, probe_bot_name, probe_error, probe_at)
                VALUES (1, ?, ?, ?, NULL, NULL, NULL, NULL)
                ON CONFLICT(slot) DO UPDATE SET
                    enabled=excluded.enabled,
                    target=coalesce(excluded.target, grok_cli_status.target),
                    command=excluded.command,
                    probe_connected=NULL,
                    probe_bot_name=NULL,
                    probe_error=NULL,
                    probe_at=NULL""",
                (1 if self.grok_cli_enabled else 0, self.grok_cli_target, self.grok_cli_command))

            previous = db.execute("SELECT session_id FROM muse_status WHERE slot=1").fetchone()
            prior_session = previous["session_id"] if previous else None
            # Prevent queued outbox messages from a previous side chat from leaking
            # into a newly rebound Muse session_id.
            if self.muse_enabled and self.muse_session_id and prior_session and prior_session != self.muse_session_id:
                stale_requests = db.execute("""
                    SELECT request_id, source FROM muse_outbox
                    WHERE kind='request' AND state IN ('queued','sending')
                      AND (session_id IS NULL OR session_id!=?)
                """, (self.muse_session_id,)).fetchall()
                db.execute("""UPDATE muse_outbox
                    SET state='failed', last_error='session_id_changed'
                    WHERE state IN ('queued','sending') AND (session_id IS NULL OR session_id!=?)""",
                    (self.muse_session_id,))
                for item in stale_requests:
                    updated = db.execute("""UPDATE route_requests
                        SET state='delivery_failed', error='session_id_changed'
                        WHERE id=? AND state='queued'""", (item["request_id"],))
                    if updated.rowcount and item["source"] == "grok":
                        req_row = db.execute(
                            "SELECT source, grok_push, grok_target FROM route_requests WHERE id=?",
                            (item["request_id"],),
                        ).fetchone()
                        if req_row and self._can_push_grok(req_row):
                            self._queue_grok_outbox(
                                db, kind="notice", request_id=item["request_id"], source="muse",
                                reply_kind="failed",
                                text="原委托未能送达 Muse（原因：session_id_changed），请按需重试。",
                                now=now, deadline=self._grok_reply_deadline(now),
                            )
                    elif updated.rowcount and item["source"] == "dot":
                        self._notify_dot_failure(
                            db, request_id=item["request_id"], source="dot",
                            target="muse", state="delivery_failed", error="session_id_changed", now=now,
                        )
            db.execute("UPDATE muse_outbox SET state='queued', next_attempt=? WHERE state='sending'", (now,))
            db.execute("UPDATE dot_outbox SET delivery_state='queued', next_attempt=? WHERE delivery_state='sending'", (now,))
            db.execute("""UPDATE route_requests SET dot_inflight_until=NULL
                WHERE target='dot' AND state='queued' AND dot_inflight_until IS NOT NULL""")
            db.execute("""INSERT INTO muse_status (slot, enabled, socket_path, session_id)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(slot) DO UPDATE SET
                    enabled=excluded.enabled,
                    socket_path=excluded.socket_path,
                    session_id=coalesce(excluded.session_id, muse_status.session_id)""",
                (1 if self.muse_enabled else 0, self.muse_socket, self.muse_session_id))

    def agent_label(self, agent_id):
        return BUILTIN_LABELS.get(agent_id) or self.peer_labels.get(agent_id) or agent_id

    def allowed_targets(self, source):
        if source in ROUTES:
            targets = set(ROUTES[source])
        elif source in self.peers:
            targets = set(BUILTIN_AGENTS)
        else:
            return set()
        if not self.muse_enabled:
            targets.discard("muse")
        return targets

    def _allowed_reply_target(self, source, target, parent_source):
        return (
            isinstance(target, str)
            and target != source
            and (target in ROUTES.get(source, set()) or target in self.peers or target == parent_source)
        )

    def connect(self):
        db = sqlite3.connect(self.database, isolation_level="IMMEDIATE", timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def connect_ro(self):
        db = sqlite3.connect(self.database, isolation_level=None, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        return db

    def _wake(self, target=None, *, notify=True):
        if self.wake is not None:
            self.wake(target)
        if notify:
            self.notify()

    def _queue_muse_outbox(self, db, *, kind, request_id, source, text, now, deadline,
                           reply_kind=None, reply_to=None, grok_id=None, grok_result_id=None,
                           attachments=None):
        db.execute("""INSERT OR IGNORE INTO muse_outbox
            (id, kind, request_id, source, reply_kind, text, reply_to, grok_id, grok_result_id,
             session_id, created, next_attempt, deadline, attachments)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            secrets.token_hex(16), kind, request_id, source, reply_kind, text, reply_to,
            grok_id, grok_result_id, self.muse_session_id, now, now, deadline, attachments,
        ))

    def _queue_grok_outbox(self, db, *, kind, request_id, source, text, now, deadline,
                           reply_kind=None, reply_to=None, attachments=None):
        db.execute("""INSERT OR IGNORE INTO grok_outbox
            (id, kind, request_id, source, reply_kind, text, reply_to, target,
             created, next_attempt, deadline, attachments)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (
            secrets.token_hex(16), kind, request_id, source, reply_kind, text, reply_to,
            self.grok_cli_target, now, now, deadline, attachments,
        ))

    def _reply_deadline(self, now):
        return now + max(self.delivery_seconds, MUSE_REPLY_DELIVERY_SECONDS)

    def _grok_reply_deadline(self, now):
        return now + max(self.delivery_seconds, GROK_REPLY_DELIVERY_SECONDS)

    def _dot_reply_deadline(self, now):
        return now + max(self.delivery_seconds, DOT_REPLY_DELIVERY_SECONDS)

    @staticmethod
    def _clean_dot_error(value):
        if value is None:
            return None
        cleaned = DOT_ERROR_CONTROL.sub(" ", str(value)).strip()
        return cleaned[:120] if cleaned else None

    def _queue_dot_outbox(self, db, *, request_id, target, state, now, reply=None,
                          reply_kind=None, error=None, grok_id=None, grok_result_id=None,
                          attachments=None):
        db.execute("""INSERT OR IGNORE INTO dot_outbox
            (id, request_id, target, state, reply, reply_kind, error,
             grok_id, grok_result_id, created, next_attempt, deadline, attachments)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            secrets.token_hex(16), request_id, target, state,
            reply if state == "answered" else None,
            (reply_kind or "answer") if state == "answered" else None,
            self._clean_dot_error(error) if state != "answered" else None,
            grok_id, grok_result_id, now, now, self._dot_reply_deadline(now),
            attachments if state == "answered" else None,
        ))

    def _notify_dot_failure(self, db, *, request_id, source, target, state, error, now):
        if source != "dot":
            return
        db.execute("UPDATE route_requests SET dot_reply_queued=1 WHERE id=?", (request_id,))
        self._queue_dot_outbox(
            db, request_id=request_id, target=target, state=state, error=error, now=now,
        )

    def _can_push_grok(self, row):
        if not (self.grok_cli_enabled and self.grok_cli_target):
            return False
        if row["source"] != "grok" or not row["grok_push"]:
            return False
        bound_target = row["grok_target"]
        return bool(bound_target and _same_grok_target(bound_target, self.grok_cli_target))

    @staticmethod
    def _recover_expired_sending(db, now):
        # Any sending row whose lease elapsed without a delivery receipt may have reached Grok;
        # never resend blindly—transition to read-only thread reconciliation.
        db.execute("""UPDATE grok_outbox
            SET state='uncertain', reconcile_attempts=0, next_attempt=?,
                last_error=coalesce(last_error, 'send_interrupted')
            WHERE state='sending' AND next_attempt<=?""", (now, now))

    @staticmethod
    def _recover_expired_muse_sending(db, now):
        db.execute("""UPDATE muse_outbox
            SET state='queued'
            WHERE state='sending' AND next_attempt<=?""", (now,))

    @staticmethod
    def _recover_expired_dot_reply_sending(db, now):
        db.execute("""UPDATE dot_outbox
            SET delivery_state='queued'
            WHERE delivery_state='sending' AND next_attempt<=?""", (now,))

    def _resolve_attachments(self, attachments):
        normalized = normalize_attachments(attachments)
        if normalized is None:
            return None, None
        if self.file_store is None:
            raise Rejected("files_disabled", 403)
        metas = self.file_store.describe_files(normalized)
        return normalized, json.dumps(metas, ensure_ascii=False)

    def _hydrate_attachments(self, raw_ids):
        file_ids = _decode_attachments_json(raw_ids)
        if not file_ids or self.file_store is None:
            return None
        try:
            return self.file_store.describe_files(file_ids)
        except Rejected:
            # If files expired after delivery, omit or return None gracefully without failing read.
            result = []
            for file_id in file_ids:
                try:
                    meta = self.file_store.get_file(file_id)
                except Rejected:
                    continue
                result.append({
                    "file_id": meta["file_id"],
                    "filename": meta["filename"],
                    "mime_type": meta["mime_type"],
                    "size_bytes": meta["size_bytes"],
                    "sha256": meta["sha256"],
                    "is_text": meta["is_text"],
                    "is_image": meta["is_image"],
                })
            return result or None

    def _answer_inbound_muse(self, db, parent, target, request_id, text, now, *,
                             attachments_ids=None, attachments_meta_json=None):
        if parent["source"] != target:
            raise Rejected("reply_target_mismatch", 409)
        attachments_json = json.dumps(attachments_ids, ensure_ascii=False) if attachments_ids else None
        if parent["state"] == "answered":
            if (parent["reply_request_id"] == request_id and parent["reply"] == text
                    and parent["reply_attachments"] == attachments_json):
                return {"request_id": request_id, "reply_to": parent["id"],
                        "state": "reply_saved", "duplicate": True}
            raise Rejected("reply_already_saved", 409)
        if db.execute("SELECT 1 FROM route_requests WHERE id=? OR reply_request_id=?",
                      (request_id, request_id)).fetchone():
            raise Rejected("request_id_conflict", 409)
        push_to_grok = self._can_push_grok(parent)
        push_to_dot = parent["source"] == "dot"
        if parent["state"] == "delivered":
            # Delivered inbound Muse requests do not expire waiting for a reply.
            updated = db.execute("""
                UPDATE route_requests
                SET state='answered', reply=?, kind='answer', error=NULL, reply_request_id=?,
                    reply_attachments=?,
                    grok_reply_queued=CASE WHEN ? THEN 1 ELSE grok_reply_queued END,
                    dot_reply_queued=CASE WHEN ? THEN 1 ELSE dot_reply_queued END
                WHERE id=? AND state='delivered'
            """, (text, request_id, attachments_json, 1 if push_to_grok else 0, 1 if push_to_dot else 0, parent["id"]))
        elif parent["state"] == "queued":
            if not parent["attempts"]:
                raise Rejected("request_not_delivered", 409)
            outbox_row = db.execute(
                "SELECT state, next_attempt FROM muse_outbox WHERE kind='request' AND request_id=?",
                (parent["id"],),
            ).fetchone()
            in_flight = bool(outbox_row and outbox_row["state"] == "sending" and outbox_row["next_attempt"] > now)
            if parent["deadline"] <= now and not in_flight:
                raise Rejected("request_closed", 409)
            updated = db.execute("""
                UPDATE route_requests
                SET state='answered', reply=?, kind='answer', error=NULL, reply_request_id=?,
                    reply_attachments=?,
                    grok_reply_queued=CASE WHEN ? THEN 1 ELSE grok_reply_queued END,
                    dot_reply_queued=CASE WHEN ? THEN 1 ELSE dot_reply_queued END
                WHERE id=? AND state='queued'
            """, (text, request_id, attachments_json, 1 if push_to_grok else 0, 1 if push_to_dot else 0, parent["id"]))
        else:
            raise Rejected("request_closed", 409)
        if not updated.rowcount:
            raise Rejected("request_closed", 409)
        if push_to_grok:
            self._queue_grok_outbox(
                db, kind="reply", request_id=parent["id"], source="muse",
                reply_kind="answer", text=text, now=now, deadline=self._grok_reply_deadline(now),
                attachments=attachments_meta_json,
            )
        if push_to_dot:
            self._queue_dot_outbox(
                db, request_id=parent["id"], target="muse", state="answered",
                reply=text, reply_kind="answer", now=now,
                attachments=attachments_meta_json,
            )
        # If Muse already received and answered the inbound request before outbox
        # confirmation was persisted, do not redeliver the request prompt.
        db.execute("""
            UPDATE muse_outbox SET state='delivered', delivered_at=coalesce(delivered_at, ?)
            WHERE kind='request' AND request_id=? AND state IN ('queued','sending')
        """, (now, parent["id"]))
        LOG.info("muse_reply_saved request=%s reply_to=%s target=%s", request_id, parent["id"], target)
        return {"request_id": request_id, "reply_to": parent["id"],
                "state": "reply_saved", "duplicate": False}

    def _answer_inbound_grok(self, db, parent, target, request_id, text, now, *,
                             attachments_ids=None, attachments_meta_json=None):
        if parent["source"] != target:
            raise Rejected("reply_target_mismatch", 409)
        attachments_json = json.dumps(attachments_ids, ensure_ascii=False) if attachments_ids else None
        if parent["state"] == "answered":
            if (parent["reply_request_id"] == request_id and parent["reply"] == text
                    and parent["reply_attachments"] == attachments_json):
                return {"request_id": request_id, "reply_to": parent["id"],
                        "state": "reply_saved", "duplicate": True}
            raise Rejected("reply_already_saved", 409)
        if db.execute("SELECT 1 FROM route_requests WHERE id=? OR reply_request_id=?",
                      (request_id, request_id)).fetchone():
            raise Rejected("request_id_conflict", 409)
        push_to_muse = bool(self.muse_enabled and parent["source"] == "muse" and parent["muse_push"])
        push_to_dot = parent["source"] == "dot"
        if parent["state"] == "delivered":
            updated = db.execute("""
                UPDATE route_requests
                SET state='answered', reply=?, kind='answer', error=NULL, reply_request_id=?,
                    reply_attachments=?,
                    muse_reply_queued=CASE WHEN ? THEN 1 ELSE muse_reply_queued END,
                    dot_reply_queued=CASE WHEN ? THEN 1 ELSE dot_reply_queued END
                WHERE id=? AND state='delivered'
            """, (text, request_id, attachments_json, 1 if push_to_muse else 0, 1 if push_to_dot else 0, parent["id"]))
        elif parent["state"] == "queued":
            if not parent["attempts"]:
                raise Rejected("request_not_delivered", 409)
            outbox_row = db.execute(
                "SELECT state, next_attempt FROM grok_outbox WHERE kind='request' AND request_id=?",
                (parent["id"],),
            ).fetchone()
            in_flight = bool(outbox_row and outbox_row["state"] == "sending" and outbox_row["next_attempt"] > now)
            uncertain = bool(outbox_row and outbox_row["state"] == "uncertain")
            if parent["deadline"] <= now and not in_flight and not (uncertain and parent["muse_push"]):
                raise Rejected("request_closed", 409)
            updated = db.execute("""
                UPDATE route_requests
                SET state='answered', reply=?, kind='answer', error=NULL, reply_request_id=?,
                    reply_attachments=?,
                    muse_reply_queued=CASE WHEN ? THEN 1 ELSE muse_reply_queued END,
                    dot_reply_queued=CASE WHEN ? THEN 1 ELSE dot_reply_queued END
                WHERE id=? AND state='queued'
            """, (text, request_id, attachments_json, 1 if push_to_muse else 0, 1 if push_to_dot else 0, parent["id"]))
        else:
            raise Rejected("request_closed", 409)
        if not updated.rowcount:
            raise Rejected("request_closed", 409)
        if push_to_muse:
            self._queue_muse_outbox(
                db, kind="reply", request_id=parent["id"], source="grok",
                reply_kind="answer", text=text, now=now, deadline=self._reply_deadline(now),
                attachments=attachments_meta_json,
            )
        if push_to_dot:
            self._queue_dot_outbox(
                db, request_id=parent["id"], target="grok", state="answered",
                reply=text, reply_kind="answer", now=now,
                attachments=attachments_meta_json,
            )
        # If Grok already received and replied before outbox confirmation or thread
        # reconciliation completed, converge the outbox row to delivered.
        db.execute("""
            UPDATE grok_outbox SET state='delivered', delivered_at=coalesce(delivered_at, ?), last_error=NULL
            WHERE kind='request' AND request_id=? AND state IN ('queued','sending','uncertain')
        """, (now, parent["id"]))
        LOG.info("grok_reply_saved request=%s reply_to=%s target=%s", request_id, parent["id"], target)
        return {"request_id": request_id, "reply_to": parent["id"],
                "state": "reply_saved", "duplicate": False}

    def submit(self, source, target, request_id, text, reply_to=None, attachments=None):
        if not identifier(request_id) or not valid_text(text) or (reply_to is not None and not identifier(reply_to)):
            raise Rejected("invalid_request", 400)
        attachments_ids, attachments_meta_json = self._resolve_attachments(attachments)
        attachments_json = json.dumps(attachments_ids, ensure_ascii=False) if attachments_ids else None
        now = self.now()
        muse_push = 0
        grok_push = 0
        grok_cli_delivery = 0
        saved_reply = None
        wake_targets = []
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if source == "muse" and reply_to is not None:
                parent = db.execute("SELECT * FROM route_requests WHERE id=?", (reply_to,)).fetchone()
                if parent is not None and parent["target"] == "muse":
                    if not self._allowed_reply_target(source, target, parent["source"]):
                        raise Rejected("route_not_allowed", 403)
                    saved_reply = self._answer_inbound_muse(
                        db, parent, target, request_id, text, now,
                        attachments_ids=attachments_ids, attachments_meta_json=attachments_meta_json,
                    )
                    if not saved_reply.get("duplicate"):
                        if self._can_push_grok(parent):
                            wake_targets.append("grok_cli")
                        if parent["source"] == "dot":
                            wake_targets.append("dot")
            elif source == "grok" and reply_to is not None:
                parent = db.execute("SELECT * FROM route_requests WHERE id=?", (reply_to,)).fetchone()
                if parent is not None and parent["target"] == "grok" and parent["grok_cli_delivery"]:
                    # Allow replying to an inbound Muse request even when muse_gadget is disabled
                    # (Muse is waiting synchronously in degraded mode).
                    if not self._allowed_reply_target(source, target, parent["source"]):
                        raise Rejected("route_not_allowed", 403)
                    saved_reply = self._answer_inbound_grok(
                        db, parent, target, request_id, text, now,
                        attachments_ids=attachments_ids, attachments_meta_json=attachments_meta_json,
                    )
                    if not saved_reply.get("duplicate"):
                        if self.muse_enabled and parent["source"] == "muse" and parent["muse_push"]:
                            wake_targets.append("muse")
                        if parent["source"] == "dot":
                            wake_targets.append("dot")
            if saved_reply is None:
                if not isinstance(target, str) or target not in self.allowed_targets(source):
                    raise Rejected("route_not_allowed", 403)
                if db.execute("SELECT 1 FROM route_requests WHERE reply_request_id=?", (request_id,)).fetchone():
                    raise Rejected("request_id_conflict")
                row = db.execute("SELECT * FROM route_requests WHERE id=?", (request_id,)).fetchone()
                if row:
                    if (row["source"], row["target"], row["text"], row["reply_to"], row["attachments"]) != (
                        source, target, text, reply_to, attachments_json
                    ):
                        raise Rejected("request_id_conflict")
                else:
                    if reply_to and not db.execute(
                        "SELECT 1 FROM route_requests WHERE id=? AND source=? AND target=?",
                        (reply_to, source, target),
                    ).fetchone():
                        raise Rejected("unknown_reply_to", 404)
                    # Async delivered items wait indefinitely for replies and must not consume
                    # outbound delivery queue capacity.
                    count = db.execute("""SELECT count(*) FROM route_requests
                        WHERE target=? AND deadline>? AND (
                            state IN ('queued','handoff')
                            OR (state='delivered' AND target!='muse' AND grok_cli_delivery=0
                                AND muse_push=0 AND grok_push=0 AND source IN ('muse','grok','dot'))
                        )""", (target, now)).fetchone()[0]
                    if count >= self.queue_limit:
                        raise Rejected("queue_full", 429)
                    muse_push = 1 if (source == "muse" and self.muse_enabled) else 0
                    grok_push = 1 if (source == "grok" and self.grok_cli_enabled) else 0
                    grok_cli_delivery = 1 if (target == "grok" and self.grok_cli_enabled) else 0
                    grok_target = self.grok_cli_target if grok_push else None
                    db.execute("""INSERT INTO route_requests
                        (id,source,target,text,reply_to,grok_id,reply_token,created,next_attempt,deadline,
                         muse_push,grok_push,grok_cli_delivery,grok_target,attachments)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
                        request_id, source, target, text, reply_to,
                        secrets.token_hex(16) if (target == "grok" and not grok_cli_delivery) else None,
                        secrets.token_hex(16) if target == "dot" else None,
                        now, now, now + self.delivery_seconds,
                        muse_push, grok_push, grok_cli_delivery, grok_target, attachments_json,
                    ))
                    if target == "muse":
                        self._queue_muse_outbox(
                            db, kind="request", request_id=request_id, source=source,
                            text=text, reply_to=reply_to, now=now, deadline=now + self.delivery_seconds,
                            attachments=attachments_meta_json,
                        )
                    elif grok_cli_delivery:
                        self._queue_grok_outbox(
                            db, kind="request", request_id=request_id, source=source,
                            text=text, reply_to=reply_to, now=now, deadline=now + self.delivery_seconds,
                            attachments=attachments_meta_json,
                        )
        if saved_reply is not None:
            if wake_targets:
                for wake_target in wake_targets:
                    self._wake(wake_target)
            else:
                self.notify()
            return saved_reply
        if not row:
            LOG.info("route_queued request=%s source=%s target=%s muse_push=%s grok_push=%s grok_cli=%s",
                     request_id, source, target, bool(muse_push), bool(grok_push), bool(grok_cli_delivery))
            if target == "dot":
                self._wake("dot", notify=False)
            elif target == "muse":
                self._wake("muse", notify=False)
            elif target == "grok":
                self._wake("grok_cli" if grok_cli_delivery else "grok", notify=False)
            response = {"request_id": request_id, "state": "queued"}
            if muse_push:
                response["delivery"] = "muse_gadget"
            elif grok_push:
                response["delivery"] = "grok_cli"
            return response
        return {**self.snapshot(row), "duplicate": True}

    def _muse_delivery_state(self, request_id, *, db=None):
        query = """SELECT state, deadline, next_attempt FROM muse_outbox
            WHERE request_id=? AND kind IN ('reply','notice')
            ORDER BY kind='notice', created DESC LIMIT 1"""
        if db is not None:
            row = db.execute(query, (request_id,)).fetchone()
        else:
            with closing(self.connect_ro()) as conn:
                row = conn.execute(query, (request_id,)).fetchone()
        if not row:
            return None
        now = self.now()
        if row["state"] == "sending":
            if row["next_attempt"] <= now and row["deadline"] <= now:
                return "failed"
            return "sending"
        if row["state"] == "queued" and row["deadline"] <= now:
            return "failed"
        return row["state"]

    def _grok_delivery_state(self, request_id, *, db=None):
        query = """SELECT state, deadline, next_attempt FROM grok_outbox
            WHERE request_id=? AND kind IN ('reply','notice')
            ORDER BY kind='notice', created DESC LIMIT 1"""
        if db is not None:
            row = db.execute(query, (request_id,)).fetchone()
        else:
            with closing(self.connect_ro()) as conn:
                row = conn.execute(query, (request_id,)).fetchone()
        if not row:
            return None
        now = self.now()
        if row["state"] == "sending":
            if row["next_attempt"] <= now and row["deadline"] <= now:
                return "failed"
            return "sending"
        if row["state"] in ("queued", "uncertain") and row["deadline"] <= now:
            return "failed"
        return row["state"]

    def _grok_request_outbox_state(self, request_id, *, db=None):
        query = """SELECT state, next_attempt FROM grok_outbox
            WHERE request_id=? AND kind='request'"""
        if db is not None:
            row = db.execute(query, (request_id,)).fetchone()
        else:
            with closing(self.connect_ro()) as conn:
                row = conn.execute(query, (request_id,)).fetchone()
        if not row:
            return None, None
        return row["state"], row["next_attempt"]

    def _muse_request_outbox_state(self, request_id, *, db=None):
        query = """SELECT state, next_attempt FROM muse_outbox
            WHERE request_id=? AND kind='request'"""
        if db is not None:
            row = db.execute(query, (request_id,)).fetchone()
        else:
            with closing(self.connect_ro()) as conn:
                row = conn.execute(query, (request_id,)).fetchone()
        if not row:
            return None, None
        return row["state"], row["next_attempt"]

    def snapshot(self, row, *, db=None, hydrate_attachments=True):
        state = row["state"]
        result = {"request_id": row["id"], "state": state}
        observed_at = self.now()
        push_only = bool(row["source"] == "muse" and row["muse_push"] and self.muse_enabled)
        grok_push_only = self._can_push_grok(row)
        if state in ("handoff", "forwarded"):
            try:
                legacy = self.grok_view(row["grok_id"])
            except Rejected as error:
                if state != "handoff" or error.status != 404:
                    raise
                projected = {**result, "state": "queued" if row["deadline"] > observed_at else "expired"}
                return self._project_muse_push(projected, row["id"], db=db) if push_only else projected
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
                return self._project_muse_push(projected, row["id"], db=db) if push_only else projected
            if row["muse_push"]:
                if phase == "queued" and pending:
                    projected = {**result, "state": "queued"}
                elif phase in ("waiting", "check_due", "idle_no_reply", "work_unknown"):
                    projected = {**result, "state": "delivered"}
                elif phase in ("queued", "delivery_expired"):
                    projected = {**result, "state": "expired", "error": phase}
                else:
                    projected = {**result, "state": "delivery_failed", "error": phase}
                return self._project_muse_push(projected, row["id"], db=db) if push_only else projected
            if phase in ("queued", "waiting", "check_due") and pending:
                return {**result, "state": "queued" if phase == "queued" else "delivered"}
            if phase in ("queued", "waiting", "check_due", "delivery_expired", "idle_no_reply"):
                return {**result, "state": "expired", "error": phase}
            return {**result, "state": "delivery_failed", "error": phase}
        if state == "answered":
            result.update(reply=row["reply"], kind=row["kind"])
            if hydrate_attachments:
                reply_attachments = self._hydrate_attachments(row["reply_attachments"]) if "reply_attachments" in row.keys() else None
                if reply_attachments:
                    result["attachments"] = reply_attachments
        elif state in PENDING and row["deadline"] <= observed_at and not (
            state == "delivered" and (
                row["target"] == "muse" or row["grok_cli_delivery"]
                or row["muse_push"] or row["grok_push"]
                or row["source"] not in BUILTIN_AGENTS
            )
        ):
            if state == "queued" and row["grok_cli_delivery"]:
                box_state, box_next = self._grok_request_outbox_state(row["id"], db=db)
                if box_state == "sending" and box_next is not None and box_next > observed_at:
                    # Keep in-flight sending requests open until their send attempt settles
                    # so confirmed deliveries just past deadline never violate monotonicity.
                    pass
                elif box_state in ("uncertain", "sending"):
                    result.update(state="delivery_failed", error="grok_delivery_unknown")
                else:
                    result.update(state="expired")
            elif state == "queued" and row["target"] == "muse":
                box_state, box_next = self._muse_request_outbox_state(row["id"], db=db)
                if box_state == "sending" and box_next is not None and box_next > observed_at:
                    pass
                else:
                    result.update(state="expired")
            elif state == "queued" and row["target"] == "dot" and row["dot_inflight_until"] is not None and row["dot_inflight_until"] > observed_at:
                pass
            else:
                result.update(state="expired")
        if row["error"]:
            result["error"] = row["error"]
        if push_only:
            return self._project_muse_push(result, row["id"], db=db)
        if grok_push_only:
            return self._project_grok_push(result, row["id"], db=db)
        return result

    def _project_muse_push(self, result, request_id, *, db=None):
        outbox_state = self._muse_delivery_state(request_id, db=db)
        # Strict mutual exclusion only when an actual SDK push record exists and has not failed.
        # Replies saved while SDK was disabled (outbox_state is None) or after push failure stay readable.
        if outbox_state in ("queued", "sending", "delivered"):
            projected = {key: value for key, value in result.items() if key != "reply"}
        else:
            projected = dict(result)
        projected["delivery"] = "muse_gadget"
        if outbox_state is not None:
            projected["muse_delivery"] = outbox_state
        return projected

    def _project_grok_push(self, result, request_id, *, db=None):
        outbox_state = self._grok_delivery_state(request_id, db=db)
        # Strict mutual exclusion only when an actual CLI push record exists and has not failed.
        # Replies saved while CLI was disabled (outbox_state is None) or after push failure stay readable.
        if outbox_state in ("queued", "sending", "uncertain", "delivered"):
            projected = {key: value for key, value in result.items() if key != "reply"}
        else:
            projected = dict(result)
        projected["delivery"] = "grok_cli"
        if outbox_state is not None:
            projected["grok_delivery"] = outbox_state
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
            with closing(self.connect_ro()) as db:
                row = db.execute("SELECT * FROM route_requests WHERE id=? AND source=?",
                                 (request_id, source)).fetchone()
                if row is None and source in ("muse", "grok"):
                    reply_row = db.execute(
                        "SELECT id FROM route_requests WHERE target=? AND reply_request_id=?",
                        (source, request_id),
                    ).fetchone()
                    if reply_row is not None:
                        return {"request_id": request_id, "reply_to": reply_row["id"], "state": "reply_saved"}
                if row is None:
                    raise Rejected("request_not_found", 404)
                result = self.snapshot(row, db=db)
            remaining = end - time.monotonic()
            if (result.get("delivery") in ("muse_gadget", "grok_cli")
                    or result["state"] not in PENDING
                    or remaining <= 0
                    or (self.stop is not None and self.stop.is_set())):
                return result
            if self.changed is not None:
                with self.changed:
                    if self.stop is not None and self.stop.is_set():
                        return result
                    self.changed.wait(min(0.5, remaining))
            else:
                time.sleep(min(0.25, remaining))

    def list_requests(self, source, *, state="all", to=None, limit=20):
        if state not in ("all", "pending", "answered", "failed"):
            raise Rejected("invalid_query", 400)
        if to is not None and to not in BUILTIN_AGENTS:
            raise Rejected("invalid_query", 400)
        if type(limit) is not int or not 1 <= limit <= 50:
            raise Rejected("invalid_query", 400)

        now = self.now()
        sql = "SELECT * FROM route_requests WHERE source=?"
        params = [source]
        if to is not None:
            sql += " AND target=?"
            params.append(to)
        if state == "pending":
            sql += " AND state IN ('queued','delivered','handoff','forwarded')"
        elif state == "answered":
            sql += " AND state IN ('answered','handoff','forwarded')"
        elif state == "failed":
            sql += (" AND (state IN ('expired','delivery_failed','handoff','forwarded')"
                    " OR (state IN ('queued','delivered') AND deadline<=?))")
            params.append(now)
        sql += " ORDER BY created DESC, rowid DESC"

        items = []
        scanned = 0
        has_more = False
        with closing(self.connect_ro()) as db:
            cursor = db.execute(sql, params)
            for row in cursor:
                scanned += 1
                snap = self.snapshot(row, db=db, hydrate_attachments=False)
                snap_state = snap["state"]
                if state == "pending" and snap_state not in PENDING:
                    pass
                elif state == "answered" and snap_state != "answered":
                    pass
                elif state == "failed" and snap_state not in ("expired", "delivery_failed"):
                    pass
                else:
                    text_preview, text_truncated = _preview_text(row["text"])
                    has_reply = isinstance(snap.get("reply"), str)
                    item = {
                        "request_id": row["id"],
                        "to": row["target"],
                        "state": snap_state,
                        "reply_to": row["reply_to"],
                        "text_preview": text_preview,
                        "text_truncated": text_truncated,
                        "has_attachments": bool(row["attachments"]),
                        "has_reply_attachments": bool(row["reply_attachments"]) if has_reply else False,
                        "created": row["created"],
                        "delivered_at": row["delivered_at"],
                        "deadline": row["deadline"],
                    }
                    if has_reply:
                        reply_preview, reply_truncated = _preview_text(snap["reply"])
                        item["reply_preview"] = reply_preview
                        item["reply_truncated"] = reply_truncated
                        item["kind"] = snap.get("kind") or "answer"
                    if snap.get("error"):
                        item["error"] = snap["error"]
                    for key in ("delivery", "muse_delivery", "grok_delivery"):
                        if key in snap:
                            item[key] = snap[key]
                    items.append(item)
                    if len(items) > limit:
                        has_more = True
                        break
                if scanned >= MAX_LIST_SCAN:
                    has_more = cursor.fetchone() is not None
                    break
        return {"requests": items[:limit], "has_more": has_more}

    def maintenance(self):
        now = self.now()
        wake_targets = set()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._recover_expired_sending(db, now)
            self._recover_expired_muse_sending(db, now)
            self._recover_expired_dot_reply_sending(db, now)
            if self.muse_enabled:
                # Only notify on undelivered requests that missed their delivery window;
                # delivered async requests stay open for late replies without timeout nags.
                expiring_dot = db.execute("""SELECT id FROM route_requests
                    WHERE source='muse' AND target='dot' AND muse_push=1
                    AND state='queued' AND deadline<=?
                    AND (dot_inflight_until IS NULL OR dot_inflight_until<=?)""", (now, now)).fetchall()
                for row in expiring_dot:
                    self._queue_muse_outbox(
                        db, kind="notice", request_id=row["id"], source="dot",
                        reply_kind="expired",
                        text="原委托在有效期内未能投递给 Dot（订阅可能离线），请按需重试。",
                        now=now, deadline=self._reply_deadline(now),
                    )
                    wake_targets.add("muse")
            if self.grok_cli_enabled:
                expiring_grok_dot = db.execute("""SELECT id, source, grok_push, grok_target FROM route_requests
                    WHERE source='grok' AND target='dot' AND grok_push=1
                    AND state='queued' AND deadline<=?
                    AND (dot_inflight_until IS NULL OR dot_inflight_until<=?)""", (now, now)).fetchall()
                for row in expiring_grok_dot:
                    if self._can_push_grok(row):
                        self._queue_grok_outbox(
                            db, kind="notice", request_id=row["id"], source="dot",
                            reply_kind="expired",
                            text="原委托在有效期内未能投递给 Dot（订阅可能离线），请按需重试。",
                            now=now, deadline=self._grok_reply_deadline(now),
                        )
                        wake_targets.add("grok_cli")
                expiring_grok_muse = db.execute("""SELECT id, source, grok_push, grok_target FROM route_requests
                    WHERE source='grok' AND target='muse' AND grok_push=1
                    AND state='queued' AND deadline<=?
                    AND NOT EXISTS (
                        SELECT 1 FROM muse_outbox m
                        WHERE m.kind='request' AND m.request_id=route_requests.id
                          AND m.state='sending' AND m.next_attempt>?
                    )""", (now, now)).fetchall()
                for row in expiring_grok_muse:
                    if self._can_push_grok(row):
                        self._queue_grok_outbox(
                            db, kind="notice", request_id=row["id"], source="muse",
                            reply_kind="expired",
                            text="原委托在有效期内未能投递给 Muse（设备可能离线），请按需重试。",
                            now=now, deadline=self._grok_reply_deadline(now),
                        )
                        wake_targets.add("grok_cli")
            expiring_grok_outbox = db.execute("""SELECT id, kind, request_id, source, state, last_error
                FROM grok_outbox
                WHERE state IN ('queued','uncertain') AND deadline<=?""", (now,)).fetchall()
            expired_grok_outbox = 0
            for item in expiring_grok_outbox:
                is_uncertain = item["state"] == "uncertain"
                reason = item["last_error"] or ("delivery_unknown" if is_uncertain else "delivery_expired")
                db.execute("UPDATE grok_outbox SET state='failed', last_error=? WHERE id=?", (reason, item["id"]))
                expired_grok_outbox += 1
                if item["kind"] == "request":
                    if is_uncertain:
                        updated = db.execute("""UPDATE route_requests
                            SET state='delivery_failed', error='grok_delivery_unknown'
                            WHERE id=? AND state='queued'""", (item["request_id"],))
                    else:
                        updated = db.execute("""UPDATE route_requests
                            SET state='expired'
                            WHERE id=? AND state='queued'""", (item["request_id"],))
                    if updated.rowcount:
                        notice_text = (
                            "原委托发往 Grok Bot 的送达状态未确认（可能超时或中断），请核对后再决定是否重试。"
                            if is_uncertain else
                            "原委托在有效期内未能投递给 Grok Bot，请按需重试。"
                        )
                        if self._notify_muse_grok_cli_failure(
                            db, item, reply_kind="failed" if is_uncertain else "expired",
                            text=notice_text, now=now,
                        ):
                            wake_targets.add("muse")
                        if item["source"] == "dot":
                            self._notify_dot_failure(
                                db, request_id=item["request_id"], source=item["source"],
                                target="grok", state="delivery_failed" if is_uncertain else "expired",
                                error="grok_delivery_unknown" if is_uncertain else "delivery_expired",
                                now=now,
                            )
                            wake_targets.add("dot")
            if expired_grok_outbox:
                self._record_grok_cli_error(db, "delivery_expired", now)
            expiring_dot_source = db.execute("""SELECT id, target FROM route_requests
                WHERE source='dot' AND deadline<=?
                  AND (state='queued' OR (
                      state='delivered' AND target!='muse' AND grok_cli_delivery=0
                      AND muse_push=0 AND grok_push=0
                  ))
                  AND (dot_inflight_until IS NULL OR dot_inflight_until<=?)
                  AND NOT EXISTS (
                      SELECT 1 FROM grok_outbox b
                      WHERE b.kind='request' AND b.request_id=route_requests.id
                        AND b.state='sending' AND b.next_attempt>?
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM muse_outbox m
                      WHERE m.kind='request' AND m.request_id=route_requests.id
                        AND m.state='sending' AND m.next_attempt>?
                  )""",
                (now, now, now, now)).fetchall()
            for row in expiring_dot_source:
                self._notify_dot_failure(
                    db, request_id=row["id"], source="dot", target=row["target"],
                    state="expired", error="delivery_expired", now=now,
                )
                wake_targets.add("dot")
            expired = db.execute("""UPDATE route_requests SET state='expired'
                WHERE deadline<=?
                  AND (state='queued' OR (
                      state='delivered' AND target!='muse' AND grok_cli_delivery=0
                      AND muse_push=0 AND grok_push=0 AND source IN ('muse','grok','dot')
                  ))
                  AND (dot_inflight_until IS NULL OR dot_inflight_until<=?)
                  AND NOT EXISTS (
                      SELECT 1 FROM grok_outbox b
                      WHERE b.kind='request' AND b.request_id=route_requests.id
                        AND b.state='sending' AND b.next_attempt>?
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM muse_outbox m
                      WHERE m.kind='request' AND m.request_id=route_requests.id
                        AND m.state='sending' AND m.next_attempt>?
                  )""",
                (now, now, now, now)).rowcount
            expired_outbox = db.execute("""UPDATE muse_outbox
                SET state='failed', last_error=coalesce(last_error, 'delivery_expired')
                WHERE state='queued' AND deadline<=?""", (now,)).rowcount
            if expired_outbox:
                self._record_muse_error(db, "delivery_expired", now)
            expired_dot_outbox = db.execute("""UPDATE dot_outbox
                SET delivery_state='failed'
                WHERE delivery_state='queued' AND deadline<=?""", (now,)).rowcount
        if expired:
            LOG.warning("route_expired count=%s", expired)
        if expired_outbox:
            LOG.warning("muse_outbox_expired count=%s", expired_outbox)
        if expired_grok_outbox:
            LOG.warning("grok_cli_outbox_expired count=%s", expired_grok_outbox)
        if expired_dot_outbox:
            LOG.warning("dot_outbox_expired count=%s", expired_dot_outbox)
        if self.file_store is not None:
            try:
                self.file_store.cleanup_expired()
            except Exception:
                LOG.warning("file_cleanup_failed")
        if wake_targets:
            for wake_target in sorted(wake_targets):
                self._wake(wake_target)
        elif expired or expired_outbox or expired_grok_outbox or expired_dot_outbox:
            self.notify()

    def claim_dot(self):
        now = self.now()
        with closing(self.connect_ro()) as db:
            ready = db.execute("""SELECT 1 FROM route_requests
                WHERE target='dot' AND state='queued' AND deadline>? AND next_attempt<=?
                LIMIT 1""", (now, now)).fetchone()
            if ready is None:
                return None
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT id AS request_id, source,text,reply_to,reply_token,attempts,created,dot_context,attachments
                FROM route_requests WHERE target='dot' AND state='queued' AND deadline>?
                AND next_attempt<=? ORDER BY created,rowid LIMIT 1""", (now, now)).fetchone()
            if row is None:
                return None
            # A process may stop after its POST reached ChatGPT. Resend the same ID after a lease.
            attempts = row["attempts"] + 1
            lease_until = now + 30
            db.execute("UPDATE route_requests SET attempts=?,next_attempt=?,dot_inflight_until=? WHERE id=?",
                       (attempts, lease_until, lease_until, row["request_id"]))
            job = {**dict(row), "attempts": attempts}
            raw_attachments = job.pop("attachments", None)
            hydrated = self._hydrate_attachments(raw_attachments)
            if hydrated:
                job["attachments"] = hydrated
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

    def _notify_dot_target_failure(self, db, row, request_id, *, reply_kind, text, now):
        wake_targets = []
        if self.muse_enabled and row["source"] == "muse" and row["muse_push"]:
            self._queue_muse_outbox(
                db, kind="notice", request_id=request_id, source="dot", reply_kind=reply_kind,
                text=text, now=now, deadline=self._reply_deadline(now),
            )
            wake_targets.append("muse")
        if self._can_push_grok(row):
            self._queue_grok_outbox(
                db, kind="notice", request_id=request_id, source="dot", reply_kind=reply_kind,
                text=text, now=now, deadline=self._grok_reply_deadline(now),
            )
            wake_targets.append("grok_cli")
        return wake_targets

    def dot_delivery(self, request_id, outcome):
        wake_targets = []
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = self.now()
            row = db.execute(
                "SELECT source,muse_push,grok_push,grok_target,attempts,state,deadline,dot_inflight_until "
                "FROM route_requests WHERE id=? AND target='dot'",
                (request_id,),
            ).fetchone()
            if not row or not row["attempts"] or row["state"] != "queued":
                return
            if outcome == "accepted":
                within_settlement = (
                    row["deadline"] > now
                    or (row["dot_inflight_until"] is not None and row["dot_inflight_until"] > now)
                )
                if within_settlement:
                    db.execute(
                        "UPDATE route_requests SET state='delivered',delivered_at=?,deadline=?,dot_inflight_until=NULL WHERE id=?",
                        (now, now + self.reply_seconds, request_id),
                    )
                else:
                    db.execute("UPDATE route_requests SET state='expired',dot_inflight_until=NULL WHERE id=?",
                               (request_id,))
                    wake_targets = self._notify_dot_target_failure(
                        db, row, request_id, reply_kind="expired",
                        text="原委托在有效期内未能投递给 Dot（订阅可能离线），请按需重试。", now=now,
                    )
            elif row["deadline"] <= now:
                db.execute("UPDATE route_requests SET state='expired',dot_inflight_until=NULL WHERE id=?",
                           (request_id,))
                wake_targets = self._notify_dot_target_failure(
                    db, row, request_id, reply_kind="expired",
                    text="原委托在有效期内未能投递给 Dot（订阅可能离线），请按需重试。", now=now,
                )
            elif outcome == "offline":
                db.execute("UPDATE route_requests SET attempts=attempts-1,next_attempt=?,dot_inflight_until=NULL WHERE id=?",
                           (now, request_id))
            elif outcome == "retry" and row["attempts"] < 5:
                db.execute("UPDATE route_requests SET next_attempt=?,dot_inflight_until=NULL WHERE id=?",
                           (now + 2 ** row["attempts"], request_id))
            else:
                db.execute("UPDATE route_requests SET state='delivery_failed',error='dot_delivery_failed',dot_inflight_until=NULL WHERE id=?",
                           (request_id,))
                wake_targets = self._notify_dot_target_failure(
                    db, row, request_id, reply_kind="failed",
                    text="原委托未能送达 Dot（原因：dot_delivery_failed），请按需重试。", now=now,
                )
        if wake_targets:
            for wake_target in wake_targets:
                self._wake(wake_target)
        else:
            self.notify()
        LOG.info("dot_delivery request=%s outcome=%s", request_id, outcome)

    def answer_dot(self, request_id, reply_token, reply, attachments=None):
        if not identifier(request_id) or not identifier(reply_token) or not valid_text(reply):
            raise Rejected("invalid_reply", 400)
        attachments_ids, attachments_meta_json = self._resolve_attachments(attachments)
        attachments_json = json.dumps(attachments_ids, ensure_ascii=False) if attachments_ids else None
        wake_targets = []
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM route_requests WHERE id=? AND target='dot'", (request_id,)).fetchone()
            if not row or not row["attempts"] or not secrets.compare_digest(row["reply_token"], reply_token):
                raise Rejected("invalid_reply_authorization", 403)
            duplicate = row["state"] == "answered"
            if duplicate and (row["reply"] != reply or row["reply_attachments"] != attachments_json):
                raise Rejected("reply_already_saved")
            if not duplicate:
                now = self.now()
                push_to_muse = bool(self.muse_enabled and row["source"] == "muse" and row["muse_push"])
                push_to_grok = self._can_push_grok(row)
                async_delivered = bool(
                    ((row["source"] == "muse" and row["muse_push"])
                     or (row["source"] == "grok" and row["grok_push"])
                     or row["source"] not in BUILTIN_AGENTS)
                    and row["state"] in ("delivered", "expired") and row["delivered_at"] is not None
                )
                on_time = row["state"] in PENDING and row["deadline"] > now
                if not on_time and not async_delivered:
                    raise Rejected("request_closed")
                if on_time:
                    updated = db.execute("""
                        UPDATE route_requests SET state='answered',reply=?,kind='answer',error=NULL,
                               reply_attachments=?,
                               muse_reply_queued=CASE WHEN ? THEN 1 ELSE muse_reply_queued END,
                               grok_reply_queued=CASE WHEN ? THEN 1 ELSE grok_reply_queued END
                        WHERE id=? AND state IN ('queued','delivered') AND deadline>?
                    """, (reply, attachments_json, 1 if push_to_muse else 0, 1 if push_to_grok else 0, request_id, now))
                else:
                    updated = db.execute("""
                        UPDATE route_requests SET state='answered',reply=?,kind='answer',error=NULL,
                               reply_attachments=?,
                               muse_reply_queued=CASE WHEN ? THEN 1 ELSE muse_reply_queued END,
                               grok_reply_queued=CASE WHEN ? THEN 1 ELSE grok_reply_queued END
                        WHERE id=? AND state IN ('delivered','expired') AND reply IS NULL
                    """, (reply, attachments_json, 1 if push_to_muse else 0, 1 if push_to_grok else 0, request_id))
                if not updated.rowcount:
                    raise Rejected("request_closed")
                if push_to_muse:
                    self._queue_muse_outbox(
                        db, kind="reply", request_id=request_id, source="dot",
                        reply_kind="answer", text=reply, now=now, deadline=self._reply_deadline(now),
                        attachments=attachments_meta_json,
                    )
                    wake_targets.append("muse")
                if push_to_grok:
                    self._queue_grok_outbox(
                        db, kind="reply", request_id=request_id, source="dot",
                        reply_kind="answer", text=reply, now=now, deadline=self._grok_reply_deadline(now),
                        attachments=attachments_meta_json,
                    )
                    wake_targets.append("grok_cli")
        if wake_targets:
            for wake_target in wake_targets:
                self._wake(wake_target)
        elif not duplicate:
            self.notify()
        LOG.info("dot_answered request=%s duplicate=%s", request_id, duplicate)
        return {"request_id": request_id, "state": "answered", "duplicate": duplicate}

    def claim_dot_reply(self):
        now = self.now()
        with closing(self.connect_ro()) as db:
            ready = db.execute("""SELECT 1 FROM dot_outbox
                WHERE (delivery_state='queued' AND deadline>? AND next_attempt<=?)
                   OR (delivery_state='sending' AND next_attempt<=?)
                LIMIT 1""", (now, now, now)).fetchone()
            if ready is None:
                return None
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._recover_expired_dot_reply_sending(db, now)
            row = db.execute("""SELECT id, request_id, target, state, reply, reply_kind, error,
                    attempts, created, attachments
                FROM dot_outbox
                WHERE delivery_state='queued' AND deadline>? AND next_attempt<=?
                ORDER BY created, rowid LIMIT 1""", (now, now)).fetchone()
            if row is None:
                return None
            attempts = row["attempts"] + 1
            db.execute("UPDATE dot_outbox SET delivery_state='sending', attempts=?, next_attempt=? WHERE id=?",
                       (attempts, now + DOT_REPLY_LEASE_SECONDS, row["id"]))
            job = {**dict(row), "delivery_state": "sending", "attempts": attempts}
            parsed_attachments = _decode_attachments_json(job.pop("attachments", None))
            if parsed_attachments:
                job["attachments"] = parsed_attachments
            return job

    def dot_reply_delivery(self, request_id, outcome):
        ack_target = None
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = self.now()
            row = db.execute("SELECT * FROM dot_outbox WHERE request_id=?", (request_id,)).fetchone()
            if not row or not row["attempts"] or row["delivery_state"] not in ("sending", "queued"):
                return
            if outcome == "accepted":
                db.execute("UPDATE dot_outbox SET delivery_state='delivered', delivered_at=? WHERE id=?",
                           (now, row["id"]))
                if row["grok_id"] and row["grok_result_id"]:
                    ack_target = (row["id"], row["grok_id"], row["grok_result_id"])
            elif row["deadline"] <= now:
                db.execute("UPDATE dot_outbox SET delivery_state='failed' WHERE id=?", (row["id"],))
                outcome = "expired"
            elif outcome == "offline":
                db.execute("UPDATE dot_outbox SET delivery_state='queued', attempts=max(0, attempts-1), next_attempt=? WHERE id=?",
                           (now, row["id"]))
            elif outcome == "retry" and row["attempts"] < DOT_REPLY_MAX_ATTEMPTS:
                delay = min(60, 2 ** min(row["attempts"], 6))
                db.execute("UPDATE dot_outbox SET delivery_state='queued', next_attempt=? WHERE id=?",
                           (now + delay, row["id"]))
            else:
                db.execute("UPDATE dot_outbox SET delivery_state='failed' WHERE id=?", (row["id"],))
                outcome = "failed"
        if ack_target is not None:
            target_outbox_id, target_grok_id, target_result_id = ack_target
            try:
                self.grok.acknowledge(target_grok_id, target_result_id, delivered_kind="dot_event")
            except (Rejected, sqlite3.Error):
                LOG.warning("dot_grok_ack_failed grok_request=%s", target_grok_id)
            else:
                with closing(self.connect()) as db, db:
                    db.execute("UPDATE dot_outbox SET grok_acked=1 WHERE id=?", (target_outbox_id,))
        self.notify()
        LOG.info("dot_reply_delivery request=%s outcome=%s", request_id, outcome)

    def _reconcile_dot_grok_acks(self):
        with closing(self.connect_ro()) as db:
            rows = db.execute("""SELECT id, grok_id, grok_result_id FROM dot_outbox
                WHERE delivery_state='delivered' AND grok_acked=0
                  AND grok_id IS NOT NULL AND grok_result_id IS NOT NULL
                ORDER BY delivered_at, rowid LIMIT 32""").fetchall()
        for row in rows:
            try:
                self.grok.acknowledge(row["grok_id"], row["grok_result_id"], delivered_kind="dot_event")
            except (Rejected, sqlite3.Error):
                LOG.warning("dot_grok_ack_failed grok_request=%s", row["grok_id"])
                continue
            with closing(self.connect()) as db, db:
                db.execute("UPDATE dot_outbox SET grok_acked=1 WHERE id=?", (row["id"],))

    def sync_grok_dot_replies(self, *, grok_id=None):
        now = self.now()
        with closing(self.connect_ro()) as db:
            if grok_id is not None:
                rows = db.execute("""SELECT * FROM route_requests
                    WHERE grok_id=? AND source='dot' AND target='grok'
                      AND dot_reply_queued=0 AND state IN ('handoff','forwarded')""",
                    (grok_id,)).fetchall()
            else:
                rows = db.execute("""SELECT * FROM route_requests
                    WHERE source='dot' AND target='grok'
                      AND dot_reply_queued=0 AND state IN ('handoff','forwarded')
                      AND created>?
                    ORDER BY created, rowid""", (now - DOT_REPLY_WATCH_SECONDS,)).fetchall()
        queued = 0
        for row in rows:
            observed_at = self.now()
            try:
                legacy = self.grok.peek(row["grok_id"])
            except Rejected as error:
                if error.status == 404:
                    continue
                LOG.warning("dot_grok_peek_failed request=%s error=%s", row["id"], error.code)
                continue

            def decide(state, deadline):
                effective_deadline = deadline
                if state == "handoff" and deadline > observed_at:
                    effective_deadline += self.delivery_seconds + self.reply_seconds
                wait_end = legacy["wait_end"]
                if legacy["result_id"] and not wait_end:
                    saved = legacy.get("saved")
                    if type(saved) in (int, float) and saved < effective_deadline:
                        return ("answered", None, legacy["kind"] or "answer")
                    return ("expired", "reply_expired", None)
                if wait_end in (
                    "wake_not_sent", "webhook_rejected", "work_ended_no_reply",
                    "delivery_unknown", "work_unknown",
                ):
                    return ("delivery_failed", wait_end, None)
                if wait_end in ("idle_no_reply", "delivery_expired"):
                    return ("expired", wait_end, None)
                if legacy["phase"] == "rejected":
                    return ("delivery_failed", "webhook_rejected", None)
                if legacy["phase"] == "released" and legacy["claim"] is None:
                    if legacy["accepted"] is None:
                        return ("expired", "delivery_expired", None)
                    return ("delivery_failed", "work_ended_no_reply", None)
                if (
                    legacy["accepted"] is None
                    and legacy["phase"] != "active"
                    and legacy["submitted"] + self.grok.delivery_seconds <= observed_at
                ):
                    if legacy["phase"] in ("sending", "unknown"):
                        return ("delivery_failed", "delivery_unknown", None)
                    return ("expired", "delivery_expired", None)
                if effective_deadline <= observed_at:
                    if legacy["accepted"] is None and legacy["phase"] in ("sending", "unknown"):
                        return ("delivery_failed", "delivery_unknown", None)
                    if legacy["phase"] == "released" and legacy["accepted"] is not None:
                        return ("delivery_failed", "work_ended_no_reply", None)
                    return (
                        "expired",
                        "delivery_expired" if legacy["accepted"] is None else "reply_expired",
                        None,
                    )
                return None

            if decide(row["state"], row["deadline"]) is None:
                continue

            with closing(self.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                # Re-read inside the write transaction to avoid TOCTOU with dispatch_grok()
                # extending deadline on handoff -> forwarded.
                current = db.execute(
                    "SELECT state, deadline, dot_reply_queued FROM route_requests WHERE id=?",
                    (row["id"],),
                ).fetchone()
                if (
                    current is None
                    or current["dot_reply_queued"]
                    or current["state"] not in ("handoff", "forwarded")
                ):
                    continue
                decision = decide(current["state"], current["deadline"])
                if decision is None:
                    continue
                terminal_state, terminal_error, raw_kind = decision
                if terminal_state == "answered":
                    updated = db.execute("""UPDATE route_requests
                        SET state='answered', reply=?, kind=?, error=NULL, dot_reply_queued=1
                        WHERE id=? AND dot_reply_queued=0 AND state IN ('handoff','forwarded')""",
                        (legacy["text"], raw_kind, row["id"]))
                    if updated.rowcount:
                        self._queue_dot_outbox(
                            db, request_id=row["id"], target="grok", state="answered",
                            reply=legacy["text"], reply_kind=raw_kind,
                            grok_id=row["grok_id"], grok_result_id=legacy["result_id"],
                            now=observed_at,
                        )
                        queued += 1
                else:
                    updated = db.execute("""UPDATE route_requests
                        SET state=?, error=?, dot_reply_queued=1
                        WHERE id=? AND dot_reply_queued=0 AND state IN ('handoff','forwarded')""",
                        (terminal_state, terminal_error, row["id"]))
                    if updated.rowcount:
                        self._queue_dot_outbox(
                            db, request_id=row["id"], target="grok", state=terminal_state,
                            error=terminal_error, now=observed_at,
                        )
                        queued += 1
        if grok_id is None:
            self._reconcile_dot_grok_acks()
        if queued > 0:
            self._wake("dot")
        return queued

    def _reconcile_grok_acks(self):
        with closing(self.connect_ro()) as db:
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
        with closing(self.connect_ro()) as db:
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
        if queued > 0:
            self._wake("muse")
        return queued

    def claim_muse(self, *, session_id=None):
        now = self.now()
        with closing(self.connect_ro()) as db:
            if session_id is not None:
                ready = db.execute("""SELECT 1 FROM muse_outbox
                    WHERE (state='queued' AND deadline>? AND next_attempt<=?
                           AND (session_id IS NULL OR session_id=?))
                       OR (state='sending' AND next_attempt<=?)
                    LIMIT 1""", (now, now, session_id, now)).fetchone()
            else:
                ready = db.execute("""SELECT 1 FROM muse_outbox
                    WHERE (state='queued' AND deadline>? AND next_attempt<=?)
                       OR (state='sending' AND next_attempt<=?)
                    LIMIT 1""", (now, now, now)).fetchone()
            if ready is None:
                return None
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._recover_expired_muse_sending(db, now)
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
            db.execute("UPDATE muse_outbox SET state='sending', attempts=?, next_attempt=? WHERE id=?",
                       (attempts, now + MUSE_CLAIM_LEASE_SECONDS, row["id"]))
            if row["kind"] == "request":
                db.execute("UPDATE route_requests SET attempts=attempts+1 WHERE id=?", (row["request_id"],))
            job = {**dict(row), "state": "sending", "attempts": attempts}
            parsed_attachments = _decode_attachments_json(job.pop("attachments", None))
            if parsed_attachments:
                job["attachments"] = parsed_attachments
            return job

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
        wake_targets = []
        effective = outcome
        effective_error = error
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = self.now()
            row = db.execute("SELECT * FROM muse_outbox WHERE id=?", (outbox_id,)).fetchone()
            if not row or not row["attempts"] or row["state"] not in ("sending", "queued"):
                return None, None
            if outcome == "accepted":
                within_settlement = (
                    row["kind"] != "request" or row["deadline"] > now or row["next_attempt"] > now
                )
                if within_settlement:
                    db.execute("""UPDATE muse_outbox
                        SET state='delivered', delivered_at=?, muse_message_id=?, last_error=NULL, offline_attempts=0
                        WHERE id=?""", (now, message_id, outbox_id))
                    self._record_muse_delivered(db, now)
                    if row["kind"] == "request":
                        db.execute("""UPDATE route_requests
                            SET state='delivered', delivered_at=?
                            WHERE id=? AND state='queued'""",
                            (now, row["request_id"]))
                    elif row["kind"] == "reply" and row["grok_id"] and row["grok_result_id"]:
                        ack_target = (outbox_id, row["grok_id"], row["grok_result_id"])
                    effective, effective_error = "accepted", None
                else:
                    reason = "delivery_expired"
                    db.execute("UPDATE muse_outbox SET state='failed', last_error=? WHERE id=?",
                               (reason, outbox_id))
                    updated = db.execute("""UPDATE route_requests SET state='expired'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                    self._record_muse_error(db, reason, now)
                    if updated.rowcount and row["source"] == "grok":
                        req_row = db.execute("SELECT source, grok_push, grok_target FROM route_requests WHERE id=?",
                                             (row["request_id"],)).fetchone()
                        if req_row and self._can_push_grok(req_row):
                            self._queue_grok_outbox(
                                db, kind="notice", request_id=row["request_id"], source="muse",
                                reply_kind="expired",
                                text="原委托在有效期内未能投递给 Muse（设备可能离线），请按需重试。",
                                now=now, deadline=self._grok_reply_deadline(now),
                            )
                            wake_targets.append("grok_cli")
                    elif updated.rowcount and row["source"] == "dot":
                        self._notify_dot_failure(
                            db, request_id=row["request_id"], source="dot",
                            target="muse", state="expired", error="delivery_expired", now=now,
                        )
                        wake_targets.append("dot")
                    effective, effective_error = "failed", reason
            elif row["kind"] == "request" and row["deadline"] <= now:
                is_permanent = outcome == "failed"
                reason = error or ("muse_delivery_failed" if is_permanent else "delivery_expired")
                db.execute("UPDATE muse_outbox SET state='failed', last_error=? WHERE id=?",
                           (reason, outbox_id))
                if is_permanent and row["source"] == "dot":
                    updated = db.execute("""UPDATE route_requests
                        SET state='delivery_failed', error='muse_delivery_failed'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                else:
                    updated = db.execute("""UPDATE route_requests SET state='expired'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                self._record_muse_error(db, reason, now)
                if updated.rowcount and row["source"] == "grok":
                    req_row = db.execute("SELECT source, grok_push, grok_target FROM route_requests WHERE id=?",
                                         (row["request_id"],)).fetchone()
                    if req_row and self._can_push_grok(req_row):
                        self._queue_grok_outbox(
                            db, kind="notice", request_id=row["request_id"], source="muse",
                            reply_kind="expired",
                            text="原委托在有效期内未能投递给 Muse（设备可能离线），请按需重试。",
                            now=now, deadline=self._grok_reply_deadline(now),
                        )
                        wake_targets.append("grok_cli")
                elif updated.rowcount and row["source"] == "dot":
                    self._notify_dot_failure(
                        db, request_id=row["request_id"], source="dot",
                        target="muse",
                        state="delivery_failed" if is_permanent else "expired",
                        error="muse_delivery_failed" if is_permanent else "delivery_expired",
                        now=now,
                    )
                    wake_targets.append("dot")
                effective, effective_error = "failed", reason
            elif outcome == "offline" and row["deadline"] > now:
                offline_attempts = row["offline_attempts"] + 1
                delay = min(15, 2 ** min(offline_attempts, 4))
                reason = error or "offline"
                db.execute("""UPDATE muse_outbox
                    SET state='queued', attempts=max(0, attempts-1), offline_attempts=?, next_attempt=?, last_error=?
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
                    SET state='queued', offline_attempts=0, next_attempt=?, last_error=?
                    WHERE id=?""", (now + delay, reason, outbox_id))
                self._record_muse_error(db, reason, now)
                effective, effective_error = "retry", reason
            else:
                reason = error or ("delivery_expired" if row["deadline"] <= now else "muse_delivery_failed")
                db.execute("UPDATE muse_outbox SET state='failed', last_error=? WHERE id=?",
                           (reason, outbox_id))
                self._record_muse_error(db, reason, now)
                if row["kind"] == "request":
                    updated = db.execute("""UPDATE route_requests
                        SET state='delivery_failed', error='muse_delivery_failed'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                    if updated.rowcount and row["source"] == "grok":
                        req_row = db.execute("SELECT source, grok_push, grok_target FROM route_requests WHERE id=?",
                                             (row["request_id"],)).fetchone()
                        if req_row and self._can_push_grok(req_row):
                            self._queue_grok_outbox(
                                db, kind="notice", request_id=row["request_id"], source="muse",
                                reply_kind="failed",
                                text=f"原委托未能送达 Muse（原因：{reason}），请按需重试。",
                                now=now, deadline=self._grok_reply_deadline(now),
                            )
                            wake_targets.append("grok_cli")
                    elif updated.rowcount and row["source"] == "dot":
                        self._notify_dot_failure(
                            db, request_id=row["request_id"], source="dot",
                            target="muse", state="delivery_failed", error="muse_delivery_failed", now=now,
                        )
                        wake_targets.append("dot")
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
        if wake_targets:
            for wake_target in wake_targets:
                self._wake(wake_target)
        else:
            self.notify()
        return effective, effective_error

    def muse_queue_health(self):
        now = self.now()
        with closing(self.connect_ro()) as db:
            queue = db.execute("""SELECT count(*) AS queued, min(created) AS oldest
                FROM muse_outbox
                WHERE (state='queued' AND deadline>?)
                   OR (state='sending' AND (deadline>? OR next_attempt>?))""", (now, now, now)).fetchone()
            status = db.execute("SELECT last_error, last_error_at, last_delivered_at FROM muse_status WHERE slot=1").fetchone()
        return {
            "queued": queue["queued"],
            "oldest_seconds": int(max(0, now - queue["oldest"])) if queue["oldest"] is not None else None,
            "last_error": status["last_error"] if status else None,
            "last_error_at": status["last_error_at"] if status else None,
            "last_delivered_at": status["last_delivered_at"] if status else None,
        }

    def claim_grok_cli(self, *, target=None):
        now = self.now()
        with closing(self.connect_ro()) as db:
            if target is not None:
                if GROK_UUID.fullmatch(target):
                    ready = db.execute("""SELECT 1 FROM grok_outbox
                        WHERE (state='queued' AND deadline>? AND next_attempt<=?
                               AND (target IS NULL OR lower(target)=lower(?)))
                           OR (state='sending' AND next_attempt<=?)
                        LIMIT 1""", (now, now, target, now)).fetchone()
                else:
                    ready = db.execute("""SELECT 1 FROM grok_outbox
                        WHERE (state='queued' AND deadline>? AND next_attempt<=?
                               AND (target IS NULL OR target=?))
                           OR (state='sending' AND next_attempt<=?)
                        LIMIT 1""", (now, now, target, now)).fetchone()
            else:
                ready = db.execute("""SELECT 1 FROM grok_outbox
                    WHERE (state='queued' AND deadline>? AND next_attempt<=?)
                       OR (state='sending' AND next_attempt<=?)
                    LIMIT 1""", (now, now, now)).fetchone()
            if ready is None:
                return None
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._recover_expired_sending(db, now)
            if target is not None:
                if GROK_UUID.fullmatch(target):
                    row = db.execute("""SELECT * FROM grok_outbox
                        WHERE state='queued' AND deadline>? AND next_attempt<=?
                          AND (target IS NULL OR lower(target)=lower(?))
                        ORDER BY created, rowid LIMIT 1""", (now, now, target)).fetchone()
                else:
                    row = db.execute("""SELECT * FROM grok_outbox
                        WHERE state='queued' AND deadline>? AND next_attempt<=?
                          AND (target IS NULL OR target=?)
                        ORDER BY created, rowid LIMIT 1""", (now, now, target)).fetchone()
            else:
                row = db.execute("""SELECT * FROM grok_outbox
                    WHERE state='queued' AND deadline>? AND next_attempt<=?
                    ORDER BY created, rowid LIMIT 1""", (now, now)).fetchone()
            if row is None:
                return None
            attempts = row["attempts"] + 1
            db.execute("UPDATE grok_outbox SET state='sending', attempts=?, next_attempt=? WHERE id=?",
                       (attempts, now + GROK_CLAIM_LEASE_SECONDS, row["id"]))
            if row["kind"] == "request":
                db.execute("UPDATE route_requests SET attempts=attempts+1 WHERE id=?", (row["request_id"],))
            job = {**dict(row), "state": "sending", "attempts": attempts}
            parsed_attachments = _decode_attachments_json(job.pop("attachments", None))
            if parsed_attachments:
                job["attachments"] = parsed_attachments
            return job

    def claim_grok_cli_reconcile(self, *, target=None):
        now = self.now()
        with closing(self.connect_ro()) as db:
            if target is not None:
                if GROK_UUID.fullmatch(target):
                    ready = db.execute("""SELECT 1 FROM grok_outbox
                        WHERE (state='uncertain' AND deadline>? AND next_attempt<=?
                               AND (target IS NULL OR lower(target)=lower(?)))
                           OR (state='sending' AND next_attempt<=?)
                        LIMIT 1""", (now, now, target, now)).fetchone()
                else:
                    ready = db.execute("""SELECT 1 FROM grok_outbox
                        WHERE (state='uncertain' AND deadline>? AND next_attempt<=?
                               AND (target IS NULL OR target=?))
                           OR (state='sending' AND next_attempt<=?)
                        LIMIT 1""", (now, now, target, now)).fetchone()
            else:
                ready = db.execute("""SELECT 1 FROM grok_outbox
                    WHERE (state='uncertain' AND deadline>? AND next_attempt<=?)
                       OR (state='sending' AND next_attempt<=?)
                    LIMIT 1""", (now, now, now)).fetchone()
            if ready is None:
                return None
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._recover_expired_sending(db, now)
            if target is not None:
                if GROK_UUID.fullmatch(target):
                    row = db.execute("""SELECT * FROM grok_outbox
                        WHERE state='uncertain' AND deadline>? AND next_attempt<=?
                          AND (target IS NULL OR lower(target)=lower(?))
                        ORDER BY next_attempt, created, rowid LIMIT 1""", (now, now, target)).fetchone()
                else:
                    row = db.execute("""SELECT * FROM grok_outbox
                        WHERE state='uncertain' AND deadline>? AND next_attempt<=?
                          AND (target IS NULL OR target=?)
                        ORDER BY next_attempt, created, rowid LIMIT 1""", (now, now, target)).fetchone()
            else:
                row = db.execute("""SELECT * FROM grok_outbox
                    WHERE state='uncertain' AND deadline>? AND next_attempt<=?
                    ORDER BY next_attempt, created, rowid LIMIT 1""", (now, now)).fetchone()
            if row is None:
                return None
            reconcile_attempts = row["reconcile_attempts"] + 1
            db.execute("UPDATE grok_outbox SET reconcile_attempts=?, next_attempt=? WHERE id=?",
                       (reconcile_attempts, now + GROK_RECONCILE_LEASE_SECONDS, row["id"]))
            return {**dict(row), "reconcile_attempts": reconcile_attempts}

    def last_grok_cli_message_id(self, target):
        with closing(self.connect_ro()) as db:
            if target is not None:
                if GROK_UUID.fullmatch(target):
                    row = db.execute("""SELECT grok_message_id FROM grok_outbox
                        WHERE state='delivered' AND grok_message_id IS NOT NULL
                          AND (target IS NULL OR lower(target)=lower(?))
                        ORDER BY delivered_at DESC, rowid DESC LIMIT 1""", (target,)).fetchone()
                else:
                    row = db.execute("""SELECT grok_message_id FROM grok_outbox
                        WHERE state='delivered' AND grok_message_id IS NOT NULL
                          AND (target IS NULL OR target=?)
                        ORDER BY delivered_at DESC, rowid DESC LIMIT 1""", (target,)).fetchone()
            else:
                row = db.execute("""SELECT grok_message_id FROM grok_outbox
                    WHERE state='delivered' AND grok_message_id IS NOT NULL
                      AND target IS NULL
                    ORDER BY delivered_at DESC, rowid DESC LIMIT 1""").fetchone()
        return row["grok_message_id"] if row else None

    @staticmethod
    def _record_grok_cli_error(db, error, now):
        db.execute("""INSERT INTO grok_cli_status (slot, last_error, last_error_at)
            VALUES (1, ?, ?)
            ON CONFLICT(slot) DO UPDATE SET last_error=excluded.last_error, last_error_at=excluded.last_error_at""",
            (error, now))

    @staticmethod
    def _record_grok_cli_delivered(db, now):
        db.execute("""INSERT INTO grok_cli_status (slot, last_delivered_at)
            VALUES (1, ?)
            ON CONFLICT(slot) DO UPDATE SET last_delivered_at=excluded.last_delivered_at""",
            (now,))

    def record_grok_cli_probe(self, *, connected, bot_name=None, error=None):
        now = self.now()
        with closing(self.connect()) as db, db:
            db.execute("""INSERT INTO grok_cli_status
                (slot, enabled, target, command, probe_connected, probe_bot_name, probe_error, probe_at)
                VALUES (1, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(slot) DO UPDATE SET
                    probe_connected=excluded.probe_connected,
                    probe_bot_name=CASE WHEN excluded.probe_connected=1
                        THEN coalesce(excluded.probe_bot_name, grok_cli_status.probe_bot_name)
                        ELSE excluded.probe_bot_name END,
                    probe_error=excluded.probe_error,
                    probe_at=excluded.probe_at""", (
                1 if self.grok_cli_enabled else 0,
                self.grok_cli_target,
                self.grok_cli_command,
                1 if connected else 0,
                bot_name,
                error,
                now,
            ))

    def _notify_muse_grok_cli_failure(self, db, row, *, reply_kind, text, now):
        if not (self.muse_enabled and row["source"] == "muse"):
            return False
        req_row = db.execute("SELECT muse_push FROM route_requests WHERE id=?", (row["request_id"],)).fetchone()
        if req_row and req_row["muse_push"]:
            self._queue_muse_outbox(
                db, kind="notice", request_id=row["request_id"], source="grok",
                reply_kind=reply_kind, text=text, now=now, deadline=self._reply_deadline(now),
            )
            return True
        return False

    def grok_cli_delivery(self, outbox_id, outcome, *, message_id=None, error=None):
        effective = outcome
        effective_error = error
        wake_targets = []
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = self.now()
            row = db.execute("SELECT * FROM grok_outbox WHERE id=?", (outbox_id,)).fetchone()
            if not row or not row["attempts"] or row["state"] != "sending":
                return None, None
            if outcome == "accepted":
                within_settlement = (
                    row["kind"] != "request" or row["deadline"] > now or row["next_attempt"] > now
                )
                if within_settlement:
                    db.execute("""UPDATE grok_outbox
                        SET state='delivered', delivered_at=?, grok_message_id=?, last_error=NULL, offline_attempts=0
                        WHERE id=?""", (now, message_id, outbox_id))
                    self._record_grok_cli_delivered(db, now)
                    if row["kind"] == "request":
                        db.execute("""UPDATE route_requests
                            SET state='delivered', delivered_at=?
                            WHERE id=? AND state='queued'""",
                            (now, row["request_id"]))
                    effective, effective_error = "accepted", None
                else:
                    reason = "delivery_expired_after_send"
                    db.execute("""UPDATE grok_outbox
                        SET state='failed', last_error=?, grok_message_id=coalesce(?, grok_message_id)
                        WHERE id=?""", (reason, message_id, outbox_id))
                    updated = db.execute("""UPDATE route_requests
                        SET state='delivery_failed', error='grok_delivery_unknown'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                    self._record_grok_cli_error(db, reason, now)
                    if updated.rowcount:
                        if self._notify_muse_grok_cli_failure(
                            db, row, reply_kind="failed",
                            text="原委托在截止时间后才确认送达 Grok Bot 主对话，当前委托已关闭；请先核对主对话进展，勿直接重发。",
                            now=now,
                        ):
                            wake_targets.append("muse")
                        if row["source"] == "dot":
                            self._notify_dot_failure(
                                db, request_id=row["request_id"], source=row["source"],
                                target="grok", state="delivery_failed", error="grok_delivery_unknown", now=now,
                            )
                            wake_targets.append("dot")
                    effective, effective_error = "failed", reason
            elif row["kind"] == "request" and row["deadline"] <= now:
                is_unknown = outcome == "unknown"
                is_permanent = outcome == "failed"
                reason = error or (
                    "delivery_unknown" if is_unknown else
                    "grok_cli_delivery_failed" if is_permanent else "delivery_expired"
                )
                db.execute("UPDATE grok_outbox SET state='failed', last_error=?, grok_message_id=coalesce(?, grok_message_id) WHERE id=?",
                           (reason, message_id, outbox_id))
                if is_unknown:
                    updated = db.execute("""UPDATE route_requests SET state='delivery_failed', error='grok_delivery_unknown'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                    notice_kind = "failed"
                    notice_text = "原委托发往 Grok Bot 的送达状态未确认（可能超时或中断），请核对后再决定是否重试。"
                    dot_state, dot_error = "delivery_failed", "grok_delivery_unknown"
                elif is_permanent:
                    updated = db.execute("""UPDATE route_requests SET state='delivery_failed', error='grok_cli_delivery_failed'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                    notice_kind = "failed"
                    notice_text = f"原委托未能送达 Grok Bot（原因：{reason}），请按需重试。"
                    dot_state, dot_error = "delivery_failed", "grok_cli_delivery_failed"
                else:
                    updated = db.execute("""UPDATE route_requests SET state='expired'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                    notice_kind = "expired"
                    notice_text = "原委托在有效期内未能投递给 Grok Bot，请按需重试。"
                    dot_state, dot_error = "expired", "delivery_expired"
                self._record_grok_cli_error(db, reason, now)
                if updated.rowcount:
                    if self._notify_muse_grok_cli_failure(
                        db, row, reply_kind=notice_kind, text=notice_text, now=now,
                    ):
                        wake_targets.append("muse")
                    if row["source"] == "dot":
                        self._notify_dot_failure(
                            db, request_id=row["request_id"], source=row["source"],
                            target="grok", state=dot_state, error=dot_error, now=now,
                        )
                        wake_targets.append("dot")
                effective, effective_error = "failed", reason
            elif outcome == "unknown":
                reason = error or "delivery_unknown"
                if row["deadline"] > now:
                    # Never resend blindly on unknown delivery; move to read-only thread reconciliation.
                    db.execute("""UPDATE grok_outbox
                        SET state='uncertain', reconcile_attempts=0, next_attempt=?, last_error=?
                        WHERE id=?""", (now + 5, reason, outbox_id))
                    self._record_grok_cli_error(db, reason, now)
                    effective, effective_error = "uncertain", reason
                else:
                    db.execute("UPDATE grok_outbox SET state='failed', last_error=? WHERE id=?",
                               (reason, outbox_id))
                    self._record_grok_cli_error(db, reason, now)
                    effective, effective_error = "failed", reason
            elif outcome == "offline" and row["deadline"] > now:
                offline_attempts = row["offline_attempts"] + 1
                delay = min(15, 2 ** min(offline_attempts, 4))
                reason = error or "offline"
                db.execute("""UPDATE grok_outbox
                    SET state='queued', attempts=max(0, attempts-1), offline_attempts=?, next_attempt=?, last_error=?
                    WHERE id=?""", (offline_attempts, now + delay, reason, outbox_id))
                if row["kind"] == "request":
                    db.execute("UPDATE route_requests SET attempts=max(0, attempts-1) WHERE id=?",
                               (row["request_id"],))
                self._record_grok_cli_error(db, reason, now)
                effective, effective_error = "offline", reason
            elif outcome == "retry" and row["attempts"] < GROK_MAX_ATTEMPTS and row["deadline"] > now:
                delay = min(30, 2 ** min(row["attempts"], 5))
                reason = error or "retry"
                db.execute("""UPDATE grok_outbox
                    SET state='queued', offline_attempts=0, next_attempt=?, last_error=?
                    WHERE id=?""", (now + delay, reason, outbox_id))
                self._record_grok_cli_error(db, reason, now)
                effective, effective_error = "retry", reason
            else:
                reason = error or ("delivery_expired" if row["deadline"] <= now else "grok_cli_delivery_failed")
                db.execute("UPDATE grok_outbox SET state='failed', last_error=? WHERE id=?",
                           (reason, outbox_id))
                self._record_grok_cli_error(db, reason, now)
                if row["kind"] == "request":
                    updated = db.execute("""UPDATE route_requests
                        SET state='delivery_failed', error='grok_cli_delivery_failed'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                    if updated.rowcount:
                        if self._notify_muse_grok_cli_failure(
                            db, row, reply_kind="failed",
                            text=f"原委托未能送达 Grok Bot（原因：{reason}），请按需重试。",
                            now=now,
                        ):
                            wake_targets.append("muse")
                        if row["source"] == "dot":
                            self._notify_dot_failure(
                                db, request_id=row["request_id"], source=row["source"],
                                target="grok", state="delivery_failed", error="grok_cli_delivery_failed", now=now,
                            )
                            wake_targets.append("dot")
                effective, effective_error = "failed", reason
        if wake_targets:
            for wake_target in wake_targets:
                self._wake(wake_target)
        else:
            self.notify()
        return effective, effective_error

    def grok_cli_reconcile(self, outbox_id, state, *, message_id=None, error=None):
        wake_targets = []
        result = (None, None)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = self.now()
            row = db.execute("SELECT * FROM grok_outbox WHERE id=?", (outbox_id,)).fetchone()
            if not row or row["state"] != "uncertain":
                return None, None
            if state == "found":
                if row["kind"] == "request" and row["deadline"] <= now:
                    reason = "delivery_expired_after_send"
                    db.execute("UPDATE grok_outbox SET state='failed', last_error=?, grok_message_id=? WHERE id=?",
                               (reason, message_id, outbox_id))
                    updated = db.execute("""UPDATE route_requests
                        SET state='delivery_failed', error='grok_delivery_unknown'
                        WHERE id=? AND state='queued'""", (row["request_id"],))
                    self._record_grok_cli_error(db, reason, now)
                    if updated.rowcount:
                        if self._notify_muse_grok_cli_failure(
                            db, row, reply_kind="failed",
                            text="原委托在截止时间后才确认送达 Grok Bot 主对话，当前委托已关闭；请先核对主对话进展，勿直接重发。",
                            now=now,
                        ):
                            wake_targets.append("muse")
                        if row["source"] == "dot":
                            self._notify_dot_failure(
                                db, request_id=row["request_id"], source=row["source"],
                                target="grok", state="delivery_failed", error="grok_delivery_unknown", now=now,
                            )
                            wake_targets.append("dot")
                    result = ("failed", reason)
                else:
                    db.execute("""UPDATE grok_outbox
                        SET state='delivered', delivered_at=?, grok_message_id=?, last_error=NULL
                        WHERE id=?""", (now, message_id, outbox_id))
                    self._record_grok_cli_delivered(db, now)
                    if row["kind"] == "request":
                        db.execute("""UPDATE route_requests
                            SET state='delivered', delivered_at=?
                            WHERE id=? AND state='queued' AND deadline>?""",
                            (now, row["request_id"], now))
                    result = ("accepted", None)
            else:
                reason = error or row["last_error"] or "delivery_unknown"
                if row["deadline"] <= now:
                    db.execute("UPDATE grok_outbox SET state='failed', last_error=? WHERE id=?",
                               (reason, outbox_id))
                    self._record_grok_cli_error(db, reason, now)
                    if row["kind"] == "request":
                        updated = db.execute("""UPDATE route_requests
                            SET state='delivery_failed', error='grok_delivery_unknown'
                            WHERE id=? AND state='queued'""", (row["request_id"],))
                        if updated.rowcount:
                            if self._notify_muse_grok_cli_failure(
                                db, row, reply_kind="failed",
                                text="原委托发往 Grok Bot 的送达状态未确认（可能超时或中断），请核对后再决定是否重试。",
                                now=now,
                            ):
                                wake_targets.append("muse")
                            if row["source"] == "dot":
                                self._notify_dot_failure(
                                    db, request_id=row["request_id"], source=row["source"],
                                    target="grok", state="delivery_failed", error="grok_delivery_unknown", now=now,
                                )
                                wake_targets.append("dot")
                    result = ("failed", reason)
                else:
                    delay = min(60, 5 * (2 ** min(max(0, row["reconcile_attempts"] - 1), 4)))
                    db.execute("UPDATE grok_outbox SET next_attempt=?, last_error=? WHERE id=?",
                               (now + delay, reason, outbox_id))
                    if error:
                        self._record_grok_cli_error(db, error, now)
                    result = ("uncertain", reason)
        if wake_targets:
            for wake_target in wake_targets:
                self._wake(wake_target)
        else:
            self.notify()
        return result

    def grok_cli_queue_health(self):
        now = self.now()
        with closing(self.connect_ro()) as db:
            queue = db.execute("""SELECT
                    sum(CASE WHEN state IN ('queued','sending') THEN 1 ELSE 0 END) AS queued,
                    sum(CASE WHEN state='uncertain' THEN 1 ELSE 0 END) AS uncertain,
                    min(created) AS oldest
                FROM grok_outbox
                WHERE (state IN ('queued','uncertain') AND deadline>?)
                   OR (state='sending' AND (deadline>? OR next_attempt>?))""", (now, now, now)).fetchone()
            status = db.execute(
                "SELECT last_error, last_error_at, last_delivered_at FROM grok_cli_status WHERE slot=1"
            ).fetchone()
        return {
            "queued": queue["queued"] or 0,
            "uncertain": queue["uncertain"] or 0,
            "oldest_seconds": int(max(0, now - queue["oldest"])) if queue["oldest"] is not None else None,
            "last_error": status["last_error"] if status else None,
            "last_error_at": status["last_error_at"] if status else None,
            "last_delivered_at": status["last_delivered_at"] if status else None,
        }

    def dispatch_grok(self):
        now = self.now()
        with closing(self.connect_ro()) as db:
            ready = db.execute("""SELECT 1 FROM route_requests q
                LEFT JOIN route_requests parent ON parent.id=q.reply_to
                WHERE q.target='grok' AND q.grok_cli_delivery=0 AND q.grok_id IS NOT NULL
                  AND (q.state='handoff' OR (q.state='queued' AND q.deadline>?
                  AND q.next_attempt<=? AND (
                      q.reply_to IS NULL
                      OR parent.state IN ('forwarded','answered')
                      OR (parent.grok_cli_delivery=1 AND parent.state='delivered')
                  )))
                LIMIT 1""", (now, now)).fetchone()
            if ready is None:
                return False
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT q.*,parent.grok_id AS grok_parent FROM route_requests q
                LEFT JOIN route_requests parent ON parent.id=q.reply_to
                WHERE q.target='grok' AND q.grok_cli_delivery=0 AND q.grok_id IS NOT NULL
                  AND (q.state='handoff' OR (q.state='queued' AND q.deadline>?
                  AND q.next_attempt<=? AND (
                      q.reply_to IS NULL
                      OR parent.state IN ('forwarded','answered')
                      OR (parent.grok_cli_delivery=1 AND parent.state='delivered')
                  )))
                ORDER BY q.state!='handoff',q.created,q.rowid LIMIT 1""", (now, now)).fetchone()
            if row is None:
                return False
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
            wake_targets = []
            with closing(self.connect()) as db, db:
                if error.status == 429:
                    db.execute("UPDATE route_requests SET state='queued',next_attempt=? WHERE id=? AND state='handoff'",
                               (fresh + 2, row["id"]))
                else:
                    state = "expired" if row["deadline"] <= fresh and error.status == 404 else "delivery_failed"
                    updated = db.execute("UPDATE route_requests SET state=?,error=? WHERE id=? AND state='handoff'",
                                         (state, error.code, row["id"]))
                    if updated.rowcount and self.muse_enabled and row["source"] == "muse" and row["muse_push"]:
                        self._queue_muse_outbox(
                            db, kind="notice", request_id=row["id"], source="grok",
                            reply_kind="expired" if state == "expired" else "failed",
                            text=f"原委托未能转交 Grok Bot（原因：{error.code}），请按需重试。",
                            now=fresh, deadline=self._reply_deadline(fresh),
                        )
                        wake_targets.append("muse")
                    elif updated.rowcount and row["source"] == "dot":
                        self._notify_dot_failure(
                            db, request_id=row["id"], source="dot",
                            target="grok", state=state, error=error.code, now=fresh,
                        )
                        wake_targets.append("dot")
            for wake_target in wake_targets:
                self._wake(wake_target)
            LOG.warning("grok_handoff request=%s error=%s", row["id"], error.code)
            return True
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
        self._wake("legacy")
        return True

    def grok_sources(self, request_ids):
        if not request_ids:
            return {}
        placeholders = ",".join("?" for _ in request_ids)
        with closing(self.connect_ro()) as db:
            rows = db.execute(f"SELECT grok_id,source FROM route_requests WHERE grok_id IN ({placeholders})",
                              request_ids).fetchall()
        return {row["grok_id"]: row["source"] for row in rows}

    def grok_attachments(self, request_ids):
        if not request_ids or self.file_store is None:
            return {}
        placeholders = ",".join("?" for _ in request_ids)
        with closing(self.connect_ro()) as db:
            rows = db.execute(
                f"SELECT grok_id,attachments FROM route_requests WHERE grok_id IN ({placeholders}) AND attachments IS NOT NULL",
                request_ids,
            ).fetchall()
        result = {}
        for row in rows:
            metas = self._hydrate_attachments(row["attachments"])
            if metas:
                result[row["grok_id"]] = metas
        return result

    def health(self):
        now = self.now()
        with closing(self.connect_ro()) as db:
            rows = db.execute("""SELECT target,count(*) AS queued,min(created) AS oldest
                FROM route_requests
                WHERE ((target='dot' AND state IN ('queued','handoff'))
                       OR (target='grok' AND grok_cli_delivery=0 AND state IN ('queued','handoff')))
                  AND deadline>?
                GROUP BY target""", (now,)).fetchall()
            queues = {row["target"]: {"queued": row["queued"], "oldest_seconds": int(max(0, now - row["oldest"]))}
                      for row in rows}
            dot_box = db.execute("""SELECT count(*) AS queued, min(created) AS oldest
                FROM dot_outbox
                WHERE (delivery_state='queued' AND deadline>?)
                   OR (delivery_state='sending' AND (deadline>? OR next_attempt>?))""", (now, now, now)).fetchone()
            if dot_box["queued"]:
                existing = queues.get("dot")
                box_age = int(max(0, now - dot_box["oldest"]))
                total = (existing["queued"] if existing else 0) + dot_box["queued"]
                oldest_age = max(existing["oldest_seconds"], box_age) if existing else box_age
                queues["dot"] = {"queued": total, "oldest_seconds": oldest_age}
            if self.grok_cli_enabled:
                grok_box = db.execute("""SELECT count(*) AS queued, min(created) AS oldest
                    FROM grok_outbox
                    WHERE (state IN ('queued','uncertain') AND deadline>?)
                       OR (state='sending' AND (deadline>? OR next_attempt>?))""", (now, now, now)).fetchone()
                if grok_box["queued"]:
                    existing = queues.get("grok")
                    total = (existing["queued"] if existing else 0) + grok_box["queued"]
                    box_age = int(max(0, now - grok_box["oldest"]))
                    oldest_age = max(existing["oldest_seconds"], box_age) if existing else box_age
                    queues["grok"] = {"queued": total, "oldest_seconds": oldest_age}
            if self.muse_enabled:
                muse = db.execute("""SELECT count(*) AS queued, min(created) AS oldest
                    FROM muse_outbox
                    WHERE (state='queued' AND deadline>?)
                       OR (state='sending' AND (deadline>? OR next_attempt>?))""", (now, now, now)).fetchone()
                if muse["queued"]:
                    queues["muse"] = {"queued": muse["queued"], "oldest_seconds": int(max(0, now - muse["oldest"]))}
        return queues
