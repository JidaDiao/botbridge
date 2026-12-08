"""MCP transport for the bridge's configured ChatGPT Dot."""

import base64
import binascii
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import logging
import re
import secrets
import sqlite3
import threading
import time

from .dot_events import CallbackError, _OPENAI_CALLBACK_HOST, _target as callback_target, signed_post
from .files import MAX_ATTACHMENTS, MAX_MCP_INLINE_UPLOAD_BYTES, MAX_MCP_READ_BYTES, SHA256
from .ledger import Rejected
from .router import ID, MAX_WAIT, identifier, valid_text


LOG = logging.getLogger("gb_muse.dot_adapter")
EVENT = "bridge.request.created"
REPLY_EVENT = "bridge.request.answered"
EVENTS = (EVENT, REPLY_EVENT)
LEGACY_VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25")
MODERN_VERSION = "2026-07-28"
SERVER_INFO = {"name": "botbridge", "version": "1.0.0"}
CAPABILITIES = {"tools": {}, "events": {}}
METHODS = {"initialize", "server/discover", "ping", "events/list", "events/subscribe",
           "events/unsubscribe", "tools/list", "tools/call"}
KEY = re.compile(r"[A-Za-z0-9_-]{32,128}")
TEXT_LIMIT = 32 * 1024
SUBSCRIPTION_SECONDS = 3600
SUBSCRIPTION_TABLE = """CREATE TABLE IF NOT EXISTS dot_subscription (
    event TEXT PRIMARY KEY,
    owner TEXT NOT NULL, id TEXT NOT NULL, url TEXT NOT NULL, secret BLOB NOT NULL,
    expires REAL NOT NULL, revision TEXT NOT NULL
)"""
SUBSCRIPTION_INTENT_TABLE = """CREATE TABLE IF NOT EXISTS dot_subscription_intent (
    event TEXT PRIMARY KEY,
    owner TEXT NOT NULL, id TEXT NOT NULL, revision TEXT NOT NULL
)"""


def object_schema(properties, required):
    return {"type": "object", "properties": properties, "required": list(required),
            "additionalProperties": False}


ID_SCHEMA = {"type": "string", "pattern": "^" + ID.pattern + "$"}
SHA256_SCHEMA = {"type": "string", "pattern": "^" + SHA256.pattern + "$"}
TEXT_SCHEMA = {"type": "string", "minLength": 1, "maxLength": TEXT_LIMIT}
ERROR_SCHEMA = {"type": "string", "minLength": 1, "maxLength": 120}
ATTACHMENT_META_SCHEMA = object_schema({
    "file_id": ID_SCHEMA,
    "filename": {"type": "string", "minLength": 1, "maxLength": 255},
    "mime_type": {"type": "string", "minLength": 1, "maxLength": 128},
    "size_bytes": {"type": "integer", "minimum": 0},
    "sha256": SHA256_SCHEMA,
    "is_text": {"type": "boolean"},
    "is_image": {"type": "boolean"},
}, ("file_id", "filename", "mime_type", "size_bytes", "sha256", "is_text", "is_image"))
ATTACHMENTS_LIST_SCHEMA = {
    "type": "array",
    "items": ATTACHMENT_META_SCHEMA,
    "minItems": 1,
    "maxItems": MAX_ATTACHMENTS,
}
ATTACHMENTS_INPUT_SCHEMA = {
    "type": "array",
    "items": ID_SCHEMA,
    "minItems": 1,
    "maxItems": MAX_ATTACHMENTS,
}
EVENT_SCHEMA = {
    "name": EVENT,
    "description": "A request from an agent addressed to this Dot. Reply using that event's request ID and token.",
    "delivery": ["webhook"],
    "inputSchema": object_schema({}, ()),
    "payloadSchema": object_schema({
        "request_id": ID_SCHEMA,
        "source": {"enum": ["muse", "grok"]},
        "text": TEXT_SCHEMA,
        "reply_to": {"anyOf": [ID_SCHEMA, {"type": "null"}]},
        "reply_token": ID_SCHEMA,
        "previous": object_schema({"text": TEXT_SCHEMA, "reply": TEXT_SCHEMA}, ("text",)),
        "attachments": ATTACHMENTS_LIST_SCHEMA,
    }, ("request_id", "source", "text", "reply_to", "reply_token")),
}
REPLY_EVENT_SCHEMA = {
    "name": REPLY_EVENT,
    "description": "An asynchronous reply or terminal status update for a request previously sent by this Dot. Do not call submit_reply or echo it back via send_request for this event.",
    "delivery": ["webhook"],
    "inputSchema": object_schema({}, ()),
    "payloadSchema": object_schema({
        "request_id": ID_SCHEMA,
        "target": {"enum": ["grok", "muse"]},
        "state": {"enum": ["answered", "expired", "delivery_failed"]},
        "reply": TEXT_SCHEMA,
        "kind": {"enum": ["answer", "question", "receipt"]},
        "error": ERROR_SCHEMA,
        "attachments": ATTACHMENTS_LIST_SCHEMA,
    }, ("request_id", "target", "state")),
}
EVENT_SCHEMAS = (EVENT_SCHEMA, REPLY_EVENT_SCHEMA)


def event_schemas(peer_names=()):
    if not peer_names:
        return EVENT_SCHEMAS
    payload_props = dict(EVENT_SCHEMA["payloadSchema"]["properties"])
    payload_props["source"] = {"enum": ["muse", "grok", *peer_names]}
    created = {
        **EVENT_SCHEMA,
        "payloadSchema": {**EVENT_SCHEMA["payloadSchema"], "properties": payload_props},
    }
    return (created, REPLY_EVENT_SCHEMA)


def tool(name, description, properties, required, *, read_only=False, destructive=False):
    return {
        "name": name,
        "description": description,
        "inputSchema": object_schema(properties, required),
        "annotations": {"readOnlyHint": read_only, "destructiveHint": destructive,
                        "openWorldHint": False, "idempotentHint": True},
    }


REPLY_TOOL = tool(
    "submit_reply", "Save a reply to one event using its own request ID and reply token.",
    {"request_id": ID_SCHEMA, "reply_token": ID_SCHEMA, "reply": TEXT_SCHEMA,
     "attachments": ATTACHMENTS_INPUT_SCHEMA},
    ("request_id", "reply_token", "reply"),
)
def send_tool(muse_enabled=False):
    if muse_enabled:
        return tool(
            "send_request", "Send a new request to Grok Bot or Muse. Replies arrive asynchronously via bridge.request.answered; reuse the request ID when retrying.",
            {"to": {"enum": ["grok", "muse"]}, "request_id": ID_SCHEMA, "text": TEXT_SCHEMA,
             "reply_to": ID_SCHEMA, "attachments": ATTACHMENTS_INPUT_SCHEMA},
            ("to", "request_id", "text"), destructive=True,
        )
    return tool(
        "send_request", "Send a new request to Grok Bot. Replies arrive asynchronously via bridge.request.answered; reuse the request ID when retrying.",
        {"to": {"const": "grok"}, "request_id": ID_SCHEMA, "text": TEXT_SCHEMA,
         "reply_to": ID_SCHEMA, "attachments": ATTACHMENTS_INPUT_SCHEMA},
        ("to", "request_id", "text"), destructive=True,
    )


SEND_TOOL = send_tool(False)
RESULT_TOOL = tool(
    "get_result", "Read the state and any reply for a request this Dot sent (also serves as fallback when asynchronous reply events are unavailable).",
    {"request_id": ID_SCHEMA, "wait_seconds": {"type": "integer", "minimum": 0,
                                               "maximum": MAX_WAIT}},
    ("request_id",), read_only=True,
)
LIST_FILES_TOOL = tool(
    "list_files", "List active non-expired files in Botbridge file storage.",
    {"limit": {"type": "integer", "minimum": 1, "maximum": 50}},
    (), read_only=True,
)
READ_FILE_TOOL = tool(
    "read_file", "Read a file slice (UTF-8 text or base64) or view an image (<= 2 MiB) from Botbridge file storage.",
    {
        "file_id": ID_SCHEMA,
        "mode": {"enum": ["auto", "text", "base64", "image"]},
        "offset": {"type": "integer", "minimum": 0},
        "max_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_MCP_READ_BYTES},
    },
    ("file_id",), read_only=True,
)
UPLOAD_FILE_TOOL = tool(
    "upload_file", "Upload a small file (decoded <= 128 KiB) to Botbridge file storage and return its file_id for send_request or submit_reply.",
    {
        "filename": {"type": "string", "minLength": 1, "maxLength": 255},
        "content": {"type": "string", "maxLength": 200 * 1024},
        "encoding": {"enum": ["utf8", "base64"]},
        "mime_type": {"type": "string", "minLength": 1, "maxLength": 128},
        "upload_id": ID_SCHEMA,
    },
    ("filename", "content"),
)
UPLOAD_FILE_CHUNK_TOOL = tool(
    "upload_file_chunk", "Upload a larger file in chunks using action=init, append, or complete.",
    {
        "action": {"enum": ["init", "append", "complete"]},
        "upload_id": ID_SCHEMA,
        "filename": {"type": "string", "minLength": 1, "maxLength": 255},
        "mime_type": {"type": "string", "minLength": 1, "maxLength": 128},
        "total_size": {"type": "integer", "minimum": 0},
        "sha256": SHA256_SCHEMA,
        "offset": {"type": "integer", "minimum": 0},
        "content": {"type": "string", "maxLength": 256 * 1024},
        "encoding": {"enum": ["utf8", "base64"]},
    },
    ("action", "upload_id"),
)
FILE_TOOLS = (LIST_FILES_TOOL, READ_FILE_TOOL, UPLOAD_FILE_TOOL, UPLOAD_FILE_CHUNK_TOOL)
TOOLS = {descriptor["name"]: descriptor for descriptor in (REPLY_TOOL, SEND_TOOL, RESULT_TOOL, *FILE_TOOLS)}


class McpError(Exception):
    def __init__(self, message, code=-32602, *, reason=None):
        super().__init__(message)
        self.code = code
        self.reason = reason


def iso_time(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def validate_openai_callback(url):
    host, _ = callback_target(url)
    if host != _OPENAI_CALLBACK_HOST:
        raise CallbackError("invalid_callback")


def tool_output(result, *, error=False):
    return {
        "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=True)}],
        "structuredContent": result,
        "isError": error,
    }


def _decode_upload_content(content, encoding):
    if not isinstance(content, str):
        raise McpError("invalid_content")
    if encoding == "utf8":
        raw = content.encode("utf-8")
    elif encoding == "base64":
        try:
            raw = base64.b64decode(content, validate=True)
        except (ValueError, binascii.Error):
            raise McpError("invalid_base64") from None
    else:
        raise McpError("invalid_encoding")
    if len(raw) > MAX_MCP_INLINE_UPLOAD_BYTES:
        raise Rejected("file_too_large", 413)
    return raw


class DotAdapter:
    def __init__(self, router, database, mcp_key, *, deliver=signed_post, file_store=None, now=time.time):
        if not isinstance(mcp_key, str) or not KEY.fullmatch(mcp_key):
            raise ValueError("invalid Dot MCP key")
        self.mcp_path = "/mcp/" + mcp_key
        self.owner = hashlib.sha256(mcp_key.encode("ascii")).hexdigest()
        self.router = router
        self.database = database
        self.deliver = deliver
        self.file_store = file_store
        self.now = now
        self.dispatch_lock = threading.Lock()
        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("BEGIN IMMEDIATE")
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "dot_subscription" in tables:
                cols = {row[1] for row in db.execute("PRAGMA table_info(dot_subscription)")}
                if "event" not in cols:
                    # Migrate legacy single-slot table in place without disrupting an active created subscription.
                    legacy = db.execute(
                        "SELECT owner, id, url, secret, expires, revision FROM dot_subscription WHERE slot = 1"
                    ).fetchall()
                    db.execute("DROP TABLE dot_subscription")
                    db.execute(SUBSCRIPTION_TABLE)
                    for row in legacy:
                        db.execute(
                            """INSERT INTO dot_subscription (event, owner, id, url, secret, expires, revision)
                               VALUES (?, ?, ?, ?, ?, ?, ?)""",
                            (EVENT, row["owner"], row["id"], row["url"], row["secret"],
                             row["expires"], row["revision"]),
                        )
            if "dot_subscription_intent" in tables:
                intent_cols = {row[1] for row in db.execute("PRAGMA table_info(dot_subscription_intent)")}
                if "event" not in intent_cols:
                    db.execute("DROP TABLE dot_subscription_intent")
            db.execute(SUBSCRIPTION_TABLE)
            db.execute(SUBSCRIPTION_INTENT_TABLE)

    def connect(self):
        db = sqlite3.connect(self.database, timeout=5)
        db.execute("PRAGMA busy_timeout=5000")
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def stored_subscription(db, event=EVENT):
        return db.execute("SELECT * FROM dot_subscription WHERE event = ?", (event,)).fetchone()

    def subscription(self, event=EVENT):
        with closing(self.connect()) as db:
            return self.stored_subscription(db, event)

    def active(self, row):
        if row is None or row["owner"] != self.owner or row["expires"] <= self.now():
            return False
        try:
            validate_openai_callback(row["url"])
        except CallbackError:
            return False
        return True

    def _event_health(self, row):
        if row is None or row["owner"] != self.owner:
            return {"subscribed": False, "expires_at": None}
        return {"subscribed": self.active(row), "expires_at": iso_time(row["expires"])}

    def health(self):
        with closing(self.connect()) as db:
            rows = {
                row["event"]: row
                for row in db.execute("SELECT * FROM dot_subscription WHERE owner = ?", (self.owner,))
            }
        events = {name: self._event_health(rows.get(name)) for name in EVENTS}
        primary = events[EVENT]
        return {
            "subscribed": primary["subscribed"],
            "expires_at": primary["expires_at"],
            "events": events,
        }

    def subscription_parameters(self, params):
        event = params.get("name")
        delivery = params.get("delivery")
        if (event not in EVENTS or params.get("arguments", {}) != {}
                or params.get("cursor") is not None or not isinstance(delivery, dict)
                or delivery.get("mode") != "webhook"):
            raise McpError("invalid_subscription")
        url = delivery.get("url")
        try:
            validate_openai_callback(url)
        except CallbackError:
            raise McpError("invalid_callback") from None
        subscription_id = hashlib.sha256(f"{self.owner}:{event}:{url}".encode("ascii")).hexdigest()
        return event, delivery, url, subscription_id

    def subscribe(self, params):
        event, delivery, url, subscription_id = self.subscription_parameters(params)
        raw_secret = delivery.get("secret")
        try:
            if not isinstance(raw_secret, str) or not raw_secret.startswith("whsec_"):
                raise ValueError
            secret = base64.b64decode(raw_secret[6:], validate=True)
            if not 24 <= len(secret) <= 64:
                raise ValueError
        except (ValueError, binascii.Error):
            raise McpError("invalid_signing_secret") from None

        ttl = params.get("ttlMs")
        if ttl is not None and (type(ttl) is not int or ttl <= 0):
            raise McpError("invalid_subscription_ttl")
        seconds = min(ttl, SUBSCRIPTION_SECONDS * 1000) / 1000 if ttl else SUBSCRIPTION_SECONDS
        revision = secrets.token_hex(16)
        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("BEGIN IMMEDIATE")
            active = self.stored_subscription(db, event)
            if self.active(active) and active["id"] != subscription_id:
                raise McpError("dot_already_subscribed")
            db.execute(
                """INSERT INTO dot_subscription_intent (event, owner, id, revision)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(event) DO UPDATE SET owner=excluded.owner, id=excluded.id,
                       revision=excluded.revision""",
                (event, self.owner, subscription_id, revision),
            )

        try:
            self.verify_callback(url, secret, subscription_id)
            expires = self.now() + seconds
            with closing(self.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                # The verified callback can be installed only while its intent
                # is current. Unsubscribe can revoke it during network I/O.
                consumed = db.execute(
                    "DELETE FROM dot_subscription_intent WHERE event = ? AND revision = ?",
                    (event, revision),
                )
                if not consumed.rowcount:
                    raise McpError("dot_subscription_changed")
                db.execute(
                    """INSERT INTO dot_subscription (event, owner, id, url, secret, expires, revision)
                       VALUES (?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(event) DO UPDATE SET owner=excluded.owner, id=excluded.id,
                           url=excluded.url, secret=excluded.secret, expires=excluded.expires,
                           revision=excluded.revision""",
                    (event, self.owner, subscription_id, url, secret, expires, revision),
                )
        except (McpError, sqlite3.Error):
            with closing(self.connect()) as db, db:
                db.execute("DELETE FROM dot_subscription_intent WHERE event = ? AND revision = ?",
                           (event, revision))
            raise
        LOG.info("dot_subscription_verified event=%s", event)
        return {"id": subscription_id, "refreshBefore": iso_time(expires), "cursor": None, "truncated": False}

    def verify_callback(self, url, secret, subscription_id):
        # A refresh may carry a new signing secret. Prove the receiver accepts
        # it before replacing the active credentials.
        challenge = secrets.token_urlsafe(24)
        try:
            status, response = self.deliver(
                url, secret, subscription_id, "msg_verification_" + secrets.token_hex(16),
                {"type": "verification", "challenge": challenge},
            )
        except CallbackError as exc:
            raise McpError("callback_verification_failed", -32015, reason=exc.reason) from None
        echo = response.get("challenge") if isinstance(response, dict) else None
        if not (200 <= status < 300 and isinstance(echo, str) and echo.isascii()
                and secrets.compare_digest(challenge, echo)):
            raise McpError("callback_verification_failed", -32015, reason="challenge_failed")

    def unsubscribe(self, params):
        event, _, _, subscription_id = self.subscription_parameters(params)
        with closing(self.connect()) as db, db:
            binding = (event, self.owner, subscription_id)
            db.execute("DELETE FROM dot_subscription WHERE event = ? AND owner = ? AND id = ?", binding)
            db.execute("DELETE FROM dot_subscription_intent WHERE event = ? AND owner = ? AND id = ?", binding)
        return {}

    def dispatch(self):
        # One process worker delivers claimed jobs sequentially. A parallel
        # maintenance call shouldn't claim overlapping jobs in the same adapter.
        if not self.dispatch_lock.acquire(blocking=False):
            return False
        try:
            sent_req = self.dispatch_one()
            sent_reply = self.dispatch_one_reply()
            return bool(sent_req or sent_reply)
        finally:
            self.dispatch_lock.release()

    def _deliver_event(self, event_name, event_id, timestamp, data, *, subscription=None):
        if subscription is None:
            subscription = self.subscription(event_name)
            if not self.active(subscription):
                return "offline"
        body = {"eventId": event_id, "name": event_name, "timestamp": iso_time(timestamp),
                "data": data, "cursor": None}
        try:
            status, _ = self.deliver(subscription["url"], subscription["secret"],
                                     subscription["id"], event_id, body)
        except CallbackError as exc:
            return "failed" if exc.reason in ("invalid_payload", "payload_too_large") else "retry"
        if 200 <= status < 300:
            return "accepted"
        if status == 410:
            with closing(self.connect()) as db, db:
                db.execute("DELETE FROM dot_subscription WHERE event = ? AND revision = ?",
                           (event_name, subscription["revision"]))
            return "offline"
        if status in (408, 425, 429) or 500 <= status < 600:
            return "retry"
        if status in (401, 403):
            # A verified renewal may have replaced the signing credential
            # while this delivery was in flight. Send the same event again.
            active = self.subscription(event_name)
            rotated = self.active(active) and active["revision"] != subscription["revision"]
            return "offline" if rotated else "failed"
        return "failed"

    def dispatch_one(self):
        if not self.active(self.subscription(EVENT)):
            return False
        job = self.router.claim_dot()
        if job is None:
            return False
        event_id = job["request_id"]
        subscription = self.subscription(EVENT)
        if not self.active(subscription):
            self.router.dot_delivery(event_id, "offline")
            return True
        data = {name: job[name] for name in ("request_id", "source", "text", "reply_to", "reply_token")}
        if job.get("previous") is not None:
            data["previous"] = job["previous"]
        if job.get("attachments"):
            data["attachments"] = job["attachments"]
        created = job["created"] if "created" in job else self.now()
        outcome = self._deliver_event(EVENT, event_id, created, data, subscription=subscription)
        self.router.dot_delivery(event_id, outcome)
        LOG.info("dot_event_%s", outcome)
        return True

    def dispatch_one_reply(self):
        if not self.active(self.subscription(REPLY_EVENT)):
            return False
        job = self.router.claim_dot_reply()
        if job is None:
            return False
        request_id = job["request_id"]
        subscription = self.subscription(REPLY_EVENT)
        if not self.active(subscription):
            self.router.dot_reply_delivery(request_id, "offline")
            return True
        data = {
            "request_id": request_id,
            "target": job["target"],
            "state": job["state"],
        }
        if job["state"] == "answered":
            data["reply"] = job["reply"]
            data["kind"] = job.get("reply_kind") or "answer"
            if job.get("attachments"):
                data["attachments"] = job["attachments"]
        elif job.get("error"):
            data["error"] = job["error"]
        created = job["created"] if "created" in job else self.now()
        outcome = self._deliver_event(REPLY_EVENT, "ans_" + request_id, created, data, subscription=subscription)
        self.router.dot_reply_delivery(request_id, outcome)
        LOG.info("dot_reply_event_%s", outcome)
        return True

    def _call_file_tool(self, name, arguments):
        if self.file_store is None:
            raise McpError("unknown_tool")
        try:
            if name == "list_files":
                limit = arguments.get("limit", 20)
                if type(limit) is not int or not 1 <= limit <= 50:
                    raise McpError("invalid_limit")
                return tool_output({"files": self.file_store.list_files(limit=limit)})
            if name == "read_file":
                file_id = arguments["file_id"]
                if not identifier(file_id):
                    raise McpError("invalid_file_id")
                mode = arguments.get("mode", "auto")
                offset = arguments.get("offset", 0)
                max_bytes = arguments.get("max_bytes", 32768)
                if mode not in ("auto", "text", "base64", "image"):
                    raise McpError("invalid_read_mode")
                if type(offset) is not int or offset < 0:
                    raise McpError("invalid_offset")
                if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_MCP_READ_BYTES:
                    raise McpError("invalid_max_bytes")
                sliced = self.file_store.read_slice(file_id, mode=mode, offset=offset, max_bytes=max_bytes)
                if sliced["mode"] == "image":
                    meta = {k: v for k, v in sliced.items() if k != "data_base64"}
                    return {
                        "content": [
                            {"type": "image", "data": sliced["data_base64"], "mimeType": sliced["mime_type"]},
                            {"type": "text", "text": json.dumps(meta, ensure_ascii=True)},
                        ],
                        "structuredContent": meta,
                        "isError": False,
                    }
                return tool_output(sliced)
            if name == "upload_file":
                filename = arguments["filename"]
                if not isinstance(filename, str) or not filename.strip():
                    raise McpError("invalid_filename")
                encoding = arguments.get("encoding", "utf8")
                raw = _decode_upload_content(arguments["content"], encoding)
                mime_type = arguments.get("mime_type")
                if mime_type is not None and not isinstance(mime_type, str):
                    raise McpError("invalid_mime_type")
                upload_id = arguments.get("upload_id")
                if upload_id is not None and not identifier(upload_id):
                    raise McpError("invalid_upload_id")
                meta = self.file_store.save_direct(
                    "dot", raw, len(raw),
                    filename=filename, mime_type=mime_type, upload_id=upload_id,
                )
                return tool_output(meta)
            # upload_file_chunk
            action = arguments["action"]
            upload_id = arguments["upload_id"]
            if not identifier(upload_id):
                raise McpError("invalid_upload_id")
            if action == "init":
                filename = arguments.get("filename")
                if not isinstance(filename, str) or not filename.strip():
                    raise McpError("invalid_filename")
                total_size = arguments.get("total_size")
                if total_size is not None and (type(total_size) is not int or total_size < 0):
                    raise McpError("invalid_total_size")
                mime_type = arguments.get("mime_type")
                if mime_type is not None and not isinstance(mime_type, str):
                    raise McpError("invalid_mime_type")
                sha = arguments.get("sha256")
                if sha is not None and (not isinstance(sha, str) or not SHA256.fullmatch(sha.lower())):
                    raise McpError("invalid_sha256")
                result = self.file_store.init_upload(
                    "dot", upload_id, filename=filename, mime_type=mime_type,
                    total_size=total_size, expected_sha256=sha,
                )
                return tool_output(result)
            if action == "append":
                offset = arguments.get("offset")
                if type(offset) is not int or offset < 0:
                    raise McpError("invalid_chunk_offset")
                content = arguments.get("content")
                encoding = arguments.get("encoding", "base64")
                raw = _decode_upload_content(content, encoding)
                if not raw:
                    raise McpError("invalid_chunk_size")
                result = self.file_store.append_chunk("dot", upload_id, offset, raw, len(raw))
                return tool_output(result)
            if action == "complete":
                sha = arguments.get("sha256")
                if sha is not None and (not isinstance(sha, str) or not SHA256.fullmatch(sha.lower())):
                    raise McpError("invalid_sha256")
                result = self.file_store.complete_upload("dot", upload_id, expected_sha256=sha)
                return tool_output(result)
            raise McpError("invalid_action")
        except Rejected as exc:
            return tool_output({"error": exc.code}, error=True)

    def call_tool(self, params):
        name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(name, str) or name not in TOOLS:
            raise McpError("unknown_tool")
        if name in ("list_files", "read_file", "upload_file", "upload_file_chunk") and self.file_store is None:
            raise McpError("unknown_tool")
        schema = TOOLS[name]["inputSchema"]
        if (not isinstance(arguments, dict) or not set(schema["required"]) <= arguments.keys()
                or not arguments.keys() <= schema["properties"].keys()):
            raise McpError("invalid_tool_arguments")
        if name in ("list_files", "read_file", "upload_file", "upload_file_chunk"):
            return self._call_file_tool(name, arguments)
        request_id = arguments["request_id"]
        if not identifier(request_id):
            raise McpError("invalid_request_id")
        try:
            if name == "send_request":
                reply_to = arguments.get("reply_to")
                if "reply_to" in arguments and not identifier(reply_to):
                    raise McpError("invalid_reply_to")
                if not isinstance(arguments["to"], str):
                    raise McpError("invalid_target")
                if not valid_text(arguments["text"]):
                    raise McpError("invalid_text")
                attachments = arguments.get("attachments")
                if attachments is not None:
                    result = self.router.submit("dot", arguments["to"], request_id, arguments["text"],
                                                reply_to, attachments=attachments)
                else:
                    result = self.router.submit("dot", arguments["to"], request_id, arguments["text"], reply_to)
            elif name == "get_result":
                wait = arguments.get("wait_seconds", 0)
                if type(wait) is not int or not 0 <= wait <= MAX_WAIT:
                    raise McpError("invalid_wait_seconds")
                result = self.router.result("dot", request_id, wait_seconds=wait)
            else:
                if not identifier(arguments["reply_token"]) or not valid_text(arguments["reply"]):
                    raise McpError("invalid_reply")
                attachments = arguments.get("attachments")
                if attachments is not None:
                    result = self.router.answer_dot(request_id, arguments["reply_token"],
                                                    arguments["reply"], attachments=attachments)
                else:
                    result = self.router.answer_dot(request_id, arguments["reply_token"], arguments["reply"])
        except Rejected as exc:
            return tool_output({"error": exc.code}, error=True)
        return tool_output(result)

    def _peer_names(self):
        raw = getattr(self.router, "peers", None)
        return tuple(raw) if isinstance(raw, dict) else ()

    def result_for(self, method, params):
        if method == "initialize":
            version = params.get("protocolVersion")
            return {"protocolVersion": version if version in LEGACY_VERSIONS else LEGACY_VERSIONS[-1],
                    "capabilities": CAPABILITIES, "serverInfo": SERVER_INFO}
        if method == "server/discover":
            return {"supportedVersions": [MODERN_VERSION], "capabilities": CAPABILITIES}
        if method == "ping":
            return {}
        if method == "events/list":
            return {"events": list(event_schemas(self._peer_names()))}
        if method == "events/subscribe":
            return self.subscribe(params)
        if method == "events/unsubscribe":
            return self.unsubscribe(params)
        if method == "tools/list":
            muse_enabled = bool(getattr(self.router, "muse_enabled", False))
            tools = [REPLY_TOOL, send_tool(muse_enabled), RESULT_TOOL]
            if self.file_store is not None:
                tools.extend(FILE_TOOLS)
            return {"tools": tools}
        if method == "tools/call":
            return self.call_tool(params)
        raise McpError("method_not_found", -32601)

    def rpc(self, request, *, protocol_version=None):
        if (not isinstance(request, dict) or request.get("jsonrpc") != "2.0"
                or not isinstance(request.get("method"), str)
                or ("id" in request and type(request["id"]) not in (int, str))):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid_request"}}
        if "id" not in request:
            return None
        response = {"jsonrpc": "2.0", "id": request["id"]}
        try:
            method = request["method"]
            log_method = method if method in METHODS else "other"
            LOG.info("dot_mcp_request method=%s version=%s", log_method, protocol_version or "unspecified")
            params = request.get("params", {})
            if not isinstance(params, dict):
                raise McpError("invalid_params")
            result = self.result_for(method, params)
            if protocol_version == MODERN_VERSION or method == "server/discover":
                result = {**result, "resultType": "complete",
                          "_meta": {"io.modelcontextprotocol/serverInfo": SERVER_INFO}}
                if method in ("server/discover", "tools/list"):
                    result.update(ttlMs=0, cacheScope="private")
            response["result"] = result
        except McpError as exc:
            error = {"code": exc.code, "message": str(exc)}
            if exc.reason is not None:
                error["data"] = {"reason": exc.reason}
            LOG.warning("dot_mcp_rejected method=%s reason=%s", log_method, exc.reason or str(exc))
            response["error"] = error
        return response
