"""Unix socket transport for delivering bridge messages to Muse via Muse Gadget SDK."""

import json
import logging
from pathlib import Path
import re
import socket
import threading
import time


LOG = logging.getLogger("gb_muse.muse_adapter")
DEFAULT_SOCKET = Path("/run/musegadget/musegadget.sock")
SESSION_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")
MAX_RESPONSE = 64 * 1024
# Keep serialized single-line JSON safely below asyncio.StreamReader's 64 KiB default line cap.
MAX_REQUEST_LINE = 63 * 1024
TRUNCATION_SUFFIX = "\n\n[正文过长已截断，完整内容请查桥接账本]"
SEND_TIMEOUT = 65.0
PROBE_TIMEOUT = 2.0
PROBE_CACHE_SECONDS = 3.0
SOURCE_LABELS = {"grok": "Grok Bot", "dot": "Dot"}
REPLY_LABELS = {
    "answer": "答复",
    "question": "反问",
    "receipt": "回执",
    "late_answer": "晚到答复",
    "late_question": "晚到反问",
    "late_receipt": "晚到回执",
}


def valid_session_id(value):
    return isinstance(value, str) and SESSION_ID.fullmatch(value) is not None


def _clean_error(value, default="muse_gadget_error"):
    cleaned = CONTROL_CHARS.sub(" ", str(value or "")).strip()
    return (cleaned or default)[:120]


def format_message(job):
    """Format an outbound Muse message with explicit origin and request ID."""
    source = job["source"]
    source_label = SOURCE_LABELS.get(source, source)
    request_id = job["request_id"]
    kind = job["kind"]
    if kind == "request":
        lines = [f"[来源：{source_label}] [新委托] [request_id：{request_id}]"]
        if job.get("reply_to"):
            lines.append(f"[关联原请求：{job['reply_to']}]")
        lines.append(job["text"])
        lines.append(
            f"\n[回传说明：完成后请通过 Botbridge 客户端回复，携带 --to {source} --reply-to {request_id}]"
        )
        return "\n".join(lines)
    if kind == "reply":
        reply_kind = job.get("reply_kind") or "answer"
        label = REPLY_LABELS.get(reply_kind, "答复")
        lines = [f"[来源：{source_label}] [{label}] [request_id：{request_id}]", job["text"]]
        if reply_kind in ("question", "late_question"):
            lines.append(
                f"\n[补充说明：如需继续补充或追问，可携带 --to {source} --reply-to {request_id}]"
            )
        return "\n".join(lines)
    reason = job.get("reply_kind") or "failed"
    tag = "投递超时" if reason == "expired" else "投递失败"
    return f"[来源：{source_label}] [{tag}] [request_id：{request_id}]\n{job['text']}"


def _bound_message(session_id, message):
    payload = {"session_id": session_id, "message": message}
    raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    if len(raw) <= MAX_REQUEST_LINE:
        return payload
    low, high = 0, len(message)
    best = TRUNCATION_SUFFIX
    while low <= high:
        mid = (low + high) // 2
        candidate = message[:mid] + TRUNCATION_SUFFIX
        encoded = (json.dumps({"session_id": session_id, "message": candidate},
                              ensure_ascii=False) + "\n").encode("utf-8")
        if len(encoded) <= MAX_REQUEST_LINE:
            best = candidate
            low = mid + 1
        else:
            high = mid - 1
    return {"session_id": session_id, "message": best}


def _exchange(socket_path, payload, timeout):
    raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(socket_path))
        sock.sendall(raw)
        with sock.makefile("rb") as stream:
            line = stream.readline(MAX_RESPONSE + 1)
    if not line or len(line) > MAX_RESPONSE:
        raise ValueError("invalid_socket_response")
    reply = json.loads(line.decode("utf-8"))
    if not isinstance(reply, dict):
        raise ValueError("invalid_socket_response")
    return reply


def send_via_socket(socket_path, session_id, message, *, timeout=SEND_TIMEOUT):
    """Send one message through musegadget.sock and classify the receipt."""
    try:
        reply = _exchange(socket_path, _bound_message(session_id, message), timeout)
    except (FileNotFoundError, ConnectionRefusedError, PermissionError) as exc:
        return "offline", None, type(exc).__name__
    except (TimeoutError, OSError, ValueError) as exc:
        return "retry", None, type(exc).__name__

    if reply.get("ok") is True:
        body = reply.get("response")
        message_id = None
        if isinstance(body, dict):
            returned_session = body.get("session_id")
            if returned_session is not None and returned_session != session_id:
                return "failed", None, "session_id_mismatch"
            if isinstance(body.get("message_id"), str) and body["message_id"]:
                message_id = body["message_id"]
        return "accepted", message_id, None

    status = reply.get("status")
    error = _clean_error(reply.get("error"), default="")
    if "not connected to the Muse" in error:
        return "offline", None, "not_connected"
    if type(status) is int:
        if status in (408, 425, 429) or 500 <= status < 600:
            return "retry", None, f"http_{status}"
        return "failed", None, f"http_{status}"
    if error.startswith("session_id must be") or error.startswith('expected {"message"'):
        return "failed", None, error
    return "retry", None, error or "muse_gadget_error"


def probe_socket(socket_path=DEFAULT_SOCKET, *, timeout=PROBE_TIMEOUT):
    """Non-invasively check socket reachability and online Muse registration."""
    try:
        reply = _exchange(socket_path, {"op": "muse_name"}, timeout)
    except (OSError, ValueError) as exc:
        return {"connected": False, "muse_name": None, "error": type(exc).__name__}
    if reply.get("ok") is True:
        name = reply.get("muse_name")
        return {"connected": True, "muse_name": name if isinstance(name, str) else None, "error": None}
    return {"connected": False, "muse_name": None, "error": _clean_error(reply.get("error"), default="unavailable")}


class MuseAdapter:
    def __init__(self, router, session_id, *, socket_path=DEFAULT_SOCKET,
                 deliver=send_via_socket, probe=probe_socket, now=time.time):
        if not valid_session_id(session_id):
            raise ValueError("invalid_muse_session_id")
        self.router = router
        self.session_id = session_id
        self.socket_path = Path(socket_path)
        self.deliver = deliver
        self.probe = probe
        self.now = now
        self.dispatch_lock = threading.Lock()
        self._probe_lock = threading.Lock()
        self._probe_cache = None

    def probe_status(self, *, force=False):
        with self._probe_lock:
            now = self.now()
            if not force and self._probe_cache is not None:
                cached_at, cached = self._probe_cache
                if 0 <= now - cached_at < PROBE_CACHE_SECONDS:
                    return dict(cached)
            live = self.probe(self.socket_path)
            self._probe_cache = (self.now(), dict(live))
            return dict(live)

    def dispatch(self):
        # Deliver one claimed outbox item at a time per process so retries and
        # socket timeouts cannot overlap for the same side chat.
        if not self.dispatch_lock.acquire(blocking=False):
            return False
        try:
            return self.dispatch_one()
        finally:
            self.dispatch_lock.release()

    def dispatch_one(self):
        job = self.router.claim_muse(session_id=self.session_id)
        if job is None:
            return False
        text = format_message(job)
        outcome, message_id, error = self.deliver(self.socket_path, self.session_id, text)
        final_outcome, final_error = self.router.muse_delivery(
            job["id"], outcome, message_id=message_id, error=error
        )
        if final_outcome == "accepted":
            LOG.info("muse_delivery_accepted request=%s kind=%s source=%s",
                     job["request_id"], job["kind"], job["source"])
        elif final_outcome == "failed":
            LOG.warning("muse_delivery_failed request=%s kind=%s error=%s",
                        job["request_id"], job["kind"], final_error or "failed")
        elif final_outcome is not None:
            LOG.warning("muse_delivery_retry request=%s kind=%s outcome=%s error=%s",
                        job["request_id"], job["kind"], final_outcome, final_error or final_outcome)
        return True

    def health(self):
        live = self.probe_status()
        queue = self.router.muse_queue_health() if self.router else {
            "queued": 0, "oldest_seconds": None,
            "last_error": None, "last_error_at": None, "last_delivered_at": None,
        }
        return {
            "enabled": True,
            "connected": bool(live.get("connected")),
            "muse_name": live.get("muse_name"),
            "error": live.get("error"),
            **queue,
        }
