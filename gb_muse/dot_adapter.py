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
from .ledger import Rejected
from .router import ID, MAX_WAIT, identifier, valid_text


LOG = logging.getLogger("gb_muse.dot_adapter")
EVENT = "bridge.request.created"
LEGACY_VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25")
MODERN_VERSION = "2026-07-28"
SERVER_INFO = {"name": "botbridge", "version": "1.0.0"}
CAPABILITIES = {"tools": {}, "events": {}}
METHODS = {"initialize", "server/discover", "ping", "events/list", "events/subscribe",
           "events/unsubscribe", "tools/list", "tools/call"}
KEY = re.compile(r"[A-Za-z0-9_-]{32,128}")
TEXT_LIMIT = 32 * 1024
SUBSCRIPTION_SECONDS = 3600
SCHEMA = """
CREATE TABLE IF NOT EXISTS dot_subscription (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    owner TEXT NOT NULL, id TEXT NOT NULL, url TEXT NOT NULL, secret BLOB NOT NULL,
    expires REAL NOT NULL, revision TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dot_subscription_intent (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    owner TEXT NOT NULL, id TEXT NOT NULL, revision TEXT NOT NULL
);
"""


def object_schema(properties, required):
    return {"type": "object", "properties": properties, "required": list(required),
            "additionalProperties": False}


ID_SCHEMA = {"type": "string", "pattern": "^" + ID.pattern + "$"}
TEXT_SCHEMA = {"type": "string", "minLength": 1, "maxLength": TEXT_LIMIT}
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
    }, ("request_id", "source", "text", "reply_to", "reply_token")),
}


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
    {"request_id": ID_SCHEMA, "reply_token": ID_SCHEMA, "reply": TEXT_SCHEMA},
    ("request_id", "reply_token", "reply"),
)
def send_tool(muse_enabled=False):
    if muse_enabled:
        return tool(
            "send_request", "Send a new request to Grok Bot or Muse. Reuse the request ID when retrying.",
            {"to": {"enum": ["grok", "muse"]}, "request_id": ID_SCHEMA, "text": TEXT_SCHEMA, "reply_to": ID_SCHEMA},
            ("to", "request_id", "text"), destructive=True,
        )
    return tool(
        "send_request", "Send a new request to Grok Bot. Reuse the request ID when retrying.",
        {"to": {"const": "grok"}, "request_id": ID_SCHEMA, "text": TEXT_SCHEMA, "reply_to": ID_SCHEMA},
        ("to", "request_id", "text"), destructive=True,
    )


SEND_TOOL = send_tool(False)
RESULT_TOOL = tool(
    "get_result", "Read the state and any reply for a request this Dot sent.",
    {"request_id": ID_SCHEMA, "wait_seconds": {"type": "integer", "minimum": 0,
                                               "maximum": MAX_WAIT}},
    ("request_id",), read_only=True,
)
TOOLS = {descriptor["name"]: descriptor for descriptor in (REPLY_TOOL, SEND_TOOL, RESULT_TOOL)}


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


class DotAdapter:
    def __init__(self, router, database, mcp_key, *, deliver=signed_post, now=time.time):
        if not isinstance(mcp_key, str) or not KEY.fullmatch(mcp_key):
            raise ValueError("invalid Dot MCP key")
        self.mcp_path = "/mcp/" + mcp_key
        self.owner = hashlib.sha256(mcp_key.encode("ascii")).hexdigest()
        self.router = router
        self.database = database
        self.deliver = deliver
        self.now = now
        self.dispatch_lock = threading.Lock()
        with closing(self.connect()) as db:
            db.executescript(SCHEMA)

    def connect(self):
        db = sqlite3.connect(self.database)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def stored_subscription(db):
        return db.execute("SELECT * FROM dot_subscription WHERE slot = 1").fetchone()

    def subscription(self):
        with closing(self.connect()) as db:
            return self.stored_subscription(db)

    def active(self, row):
        if row is None or row["owner"] != self.owner or row["expires"] <= self.now():
            return False
        try:
            validate_openai_callback(row["url"])
        except CallbackError:
            return False
        return True

    def health(self):
        subscription = self.subscription()
        if subscription is None or subscription["owner"] != self.owner:
            return {"subscribed": False, "expires_at": None}
        return {"subscribed": self.active(subscription), "expires_at": iso_time(subscription["expires"])}

    def subscription_parameters(self, params):
        delivery = params.get("delivery")
        if (params.get("name") != EVENT or params.get("arguments", {}) != {}
                or params.get("cursor") is not None or not isinstance(delivery, dict)
                or delivery.get("mode") != "webhook"):
            raise McpError("invalid_subscription")
        url = delivery.get("url")
        try:
            validate_openai_callback(url)
        except CallbackError:
            raise McpError("invalid_callback") from None
        subscription_id = hashlib.sha256(f"{self.owner}:{EVENT}:{url}".encode("ascii")).hexdigest()
        return delivery, url, subscription_id

    def subscribe(self, params):
        delivery, url, subscription_id = self.subscription_parameters(params)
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
            db.execute("BEGIN IMMEDIATE")
            active = self.stored_subscription(db)
            if self.active(active) and active["id"] != subscription_id:
                raise McpError("dot_already_subscribed")
            db.execute(
                """INSERT INTO dot_subscription_intent (slot, owner, id, revision)
                   VALUES (1, ?, ?, ?)
                   ON CONFLICT(slot) DO UPDATE SET owner=excluded.owner, id=excluded.id,
                       revision=excluded.revision""",
                (self.owner, subscription_id, revision),
            )

        try:
            self.verify_callback(url, secret, subscription_id)
            expires = self.now() + seconds
            with closing(self.connect()) as db, db:
                # The verified callback can be installed only while its intent
                # is current. Unsubscribe can revoke it during network I/O.
                consumed = db.execute(
                    "DELETE FROM dot_subscription_intent WHERE revision = ?", (revision,)
                )
                if not consumed.rowcount:
                    raise McpError("dot_subscription_changed")
                db.execute(
                    """INSERT INTO dot_subscription (slot, owner, id, url, secret, expires, revision)
                       VALUES (1, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(slot) DO UPDATE SET owner=excluded.owner, id=excluded.id,
                           url=excluded.url, secret=excluded.secret, expires=excluded.expires,
                           revision=excluded.revision""",
                    (self.owner, subscription_id, url, secret, expires, revision),
                )
        except (McpError, sqlite3.Error):
            with closing(self.connect()) as db, db:
                db.execute("DELETE FROM dot_subscription_intent WHERE revision = ?", (revision,))
            raise
        LOG.info("dot_subscription_verified")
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
        _, _, subscription_id = self.subscription_parameters(params)
        with closing(self.connect()) as db, db:
            binding = (self.owner, subscription_id)
            db.execute("DELETE FROM dot_subscription WHERE owner = ? AND id = ?", binding)
            db.execute("DELETE FROM dot_subscription_intent WHERE owner = ? AND id = ?", binding)
        return {}

    def dispatch(self):
        # One process worker delivers one claimed job at a time. A parallel
        # maintenance call shouldn't claim a second job in the same adapter.
        if not self.dispatch_lock.acquire(blocking=False):
            return
        try:
            self.dispatch_one()
        finally:
            self.dispatch_lock.release()

    def dispatch_one(self):
        if not self.active(self.subscription()):
            return
        job = self.router.claim_dot()
        if job is None:
            return
        event_id = job["request_id"]
        subscription = self.subscription()
        if not self.active(subscription):
            self.router.dot_delivery(event_id, "offline")
            return
        data = {name: job[name] for name in ("request_id", "source", "text", "reply_to", "reply_token")}
        if job.get("previous") is not None:
            data["previous"] = job["previous"]
        created = job["created"] if "created" in job else self.now()
        body = {"eventId": event_id, "name": EVENT, "timestamp": iso_time(created),
                "data": data, "cursor": None}
        try:
            status, _ = self.deliver(subscription["url"], subscription["secret"],
                                     subscription["id"], event_id, body)
        except CallbackError as exc:
            outcome = "failed" if exc.reason in ("invalid_payload", "payload_too_large") else "retry"
        else:
            if 200 <= status < 300:
                outcome = "accepted"
            elif status == 410:
                with closing(self.connect()) as db, db:
                    db.execute("DELETE FROM dot_subscription WHERE revision = ?",
                               (subscription["revision"],))
                outcome = "offline"
            elif status in (408, 425, 429) or 500 <= status < 600:
                outcome = "retry"
            elif status in (401, 403):
                # A verified renewal may have replaced the signing credential
                # while this delivery was in flight. Send the same event again.
                active = self.subscription()
                rotated = self.active(active) and active["revision"] != subscription["revision"]
                outcome = "offline" if rotated else "failed"
            else:
                outcome = "failed"
        self.router.dot_delivery(event_id, outcome)
        LOG.info("dot_event_%s", outcome)

    def call_tool(self, params):
        name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(name, str) or name not in TOOLS:
            raise McpError("unknown_tool")
        schema = TOOLS[name]["inputSchema"]
        if (not isinstance(arguments, dict) or not set(schema["required"]) <= arguments.keys()
                or not arguments.keys() <= schema["properties"].keys()):
            raise McpError("invalid_tool_arguments")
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
                result = self.router.submit("dot", arguments["to"], request_id, arguments["text"], reply_to)
            elif name == "get_result":
                wait = arguments.get("wait_seconds", 0)
                if type(wait) is not int or not 0 <= wait <= MAX_WAIT:
                    raise McpError("invalid_wait_seconds")
                result = self.router.result("dot", request_id, wait_seconds=wait)
            else:
                if not identifier(arguments["reply_token"]) or not valid_text(arguments["reply"]):
                    raise McpError("invalid_reply")
                result = self.router.answer_dot(request_id, arguments["reply_token"], arguments["reply"])
        except Rejected as exc:
            return tool_output({"error": exc.code}, error=True)
        return tool_output(result)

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
            return {"events": [EVENT_SCHEMA]}
        if method == "events/subscribe":
            return self.subscribe(params)
        if method == "events/unsubscribe":
            return self.unsubscribe(params)
        if method == "tools/list":
            muse_enabled = bool(getattr(self.router, "muse_enabled", False))
            return {"tools": [REPLY_TOOL, send_tool(muse_enabled), RESULT_TOOL]}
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
