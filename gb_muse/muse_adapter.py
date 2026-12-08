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
# musegadget daemon sets MAX_LOCAL_REQUEST = 4 MiB for base64-encoded <= 2 MiB images.
MAX_IMAGE_REQUEST_LINE = 4 * 1024 * 1024 - 4096
MAX_INLINE_IMAGE_BYTES = 2 * 1024 * 1024
TRUNCATION_SUFFIX = "\n\n[正文过长已截断，完整内容请查桥接账本]"
SEND_TIMEOUT = 90.0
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


def _format_size(size_bytes):
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KiB"
    return f"{size_bytes / (1024 * 1024):.1f} MiB"


def _format_attachments(attachments, *, inline_file_id=None):
    if not attachments:
        return ""
    lines = [f"[附件（{len(attachments)} 个）："]
    for item in attachments:
        file_id = item["file_id"]
        filename = item.get("filename") or "file.bin"
        mime_type = item.get("mime_type") or "application/octet-stream"
        size_text = _format_size(int(item.get("size_bytes", 0)))
        inline_note = "，已随本消息内嵌图片" if inline_file_id and file_id == inline_file_id else ""
        lines.append(f"- {filename} (file_id: {file_id}, {size_text}, {mime_type}{inline_note})")
        lines.append(
            f"  下载：python3 client.py --config <MUSE_CONFIG> muse file download {file_id} --out ./{filename}"
        )
    lines.append("]")
    return "\n".join(lines)


def _message_parts(job, *, inline_file_id=None, source_labels=None):
    """Split an outbound Muse message into (prefix, body, suffix) for body-only truncation."""
    labels = {**source_labels, **SOURCE_LABELS} if source_labels else SOURCE_LABELS
    source = job["source"]
    source_label = labels.get(source, source)
    request_id = job["request_id"]
    kind = job["kind"]
    body = job["text"]
    attachment_block = _format_attachments(job.get("attachments"), inline_file_id=inline_file_id)
    if kind == "request":
        header_lines = [f"[来源：{source_label}] [新委托] [request_id：{request_id}]"]
        if job.get("reply_to"):
            header_lines.append(f"[关联原请求：{job['reply_to']}]")
        prefix = "\n".join(header_lines) + "\n"
        parts = []
        if attachment_block:
            parts.append(attachment_block)
        parts.append(
            f"[回传说明：完成后请通过 Botbridge 客户端回复，携带 --to {source} --reply-to {request_id}]"
        )
        suffix = "\n\n" + "\n\n".join(parts)
        return prefix, body, suffix
    if kind == "reply":
        reply_kind = job.get("reply_kind") or "answer"
        label = REPLY_LABELS.get(reply_kind, "答复")
        prefix = f"[来源：{source_label}] [{label}] [request_id：{request_id}]\n"
        parts = []
        if attachment_block:
            parts.append(attachment_block)
        if reply_kind in ("question", "late_question"):
            parts.append(
                f"[补充说明：如需继续补充或追问，可携带 --to {source} --reply-to {request_id}]"
            )
        suffix = ("\n\n" + "\n\n".join(parts)) if parts else ""
        return prefix, body, suffix
    reason = job.get("reply_kind") or "failed"
    tag = "投递超时" if reason == "expired" else "投递失败"
    prefix = f"[来源：{source_label}] [{tag}] [request_id：{request_id}]\n"
    return prefix, body, ""


def format_message(job, *, inline_file_id=None, source_labels=None):
    """Format an outbound Muse message with explicit origin and request ID."""
    prefix, body, suffix = _message_parts(job, inline_file_id=inline_file_id, source_labels=source_labels)
    return prefix + body + suffix


def _encoded_line_bytes(session_id, message):
    return (json.dumps({"session_id": session_id, "message": message}, ensure_ascii=False) + "\n").encode("utf-8")


def _truncate_within_limit(session_id, prefix, body, suffix):
    low, high = 0, len(body)
    best = prefix + TRUNCATION_SUFFIX + suffix
    while low <= high:
        mid = (low + high) // 2
        candidate = prefix + body[:mid] + TRUNCATION_SUFFIX + suffix
        if len(_encoded_line_bytes(session_id, candidate)) <= MAX_REQUEST_LINE:
            best = candidate
            low = mid + 1
        else:
            high = mid - 1
    return best


def _bound_message(session_id, message):
    payload = {"session_id": session_id, "message": message}
    if len(_encoded_line_bytes(session_id, message)) <= MAX_REQUEST_LINE:
        return payload
    return {"session_id": session_id, "message": _truncate_within_limit(session_id, "", message, "")}


def _bound_job_message(session_id, job, *, inline_file_id=None, source_labels=None):
    """Bound an outbound job message by truncating only its body when exceeding MAX_REQUEST_LINE."""
    prefix, body, suffix = _message_parts(job, inline_file_id=inline_file_id, source_labels=source_labels)
    full = prefix + body + suffix
    if len(_encoded_line_bytes(session_id, full)) <= MAX_REQUEST_LINE:
        return full
    if len(_encoded_line_bytes(session_id, prefix + TRUNCATION_SUFFIX + suffix)) > MAX_REQUEST_LINE:
        return _bound_message(session_id, full)["message"]
    return _truncate_within_limit(session_id, prefix, body, suffix)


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


def _classify_socket_reply(reply, session_id):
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


def _send_text_only(socket_path, session_id, message, timeout):
    try:
        reply = _exchange(socket_path, _bound_message(session_id, message), timeout)
    except (FileNotFoundError, ConnectionRefusedError, PermissionError) as exc:
        return "offline", None, type(exc).__name__
    except (TimeoutError, OSError, ValueError) as exc:
        return "retry", None, type(exc).__name__
    return _classify_socket_reply(reply, session_id)


def send_via_socket(socket_path, session_id, message, *, image=None, timeout=SEND_TIMEOUT):
    """Send one message (with optional <=2 MiB image) through musegadget.sock."""
    if image is not None:
        bounded = _bound_message(session_id, message)
        payload = {"session_id": session_id, "message": bounded["message"], "image": image}
        raw_len = len((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        if raw_len <= MAX_IMAGE_REQUEST_LINE:
            try:
                reply = _exchange(socket_path, payload, timeout)
            except (FileNotFoundError, ConnectionRefusedError, PermissionError) as exc:
                return "offline", None, type(exc).__name__
            except TimeoutError:
                return "retry", None, "TimeoutError"
            except (OSError, ValueError) as exc:
                LOG.warning("muse_inline_image_fallback reason=%s", type(exc).__name__)
                return _send_text_only(socket_path, session_id, message, timeout)
            outcome, message_id, error = _classify_socket_reply(reply, session_id)
            if outcome in ("accepted", "offline"):
                return outcome, message_id, error
            if outcome == "retry" and isinstance(error, str) and error.startswith("http_"):
                return outcome, message_id, error
            LOG.warning("muse_inline_image_fallback reason=%s", error or outcome)
            return _send_text_only(socket_path, session_id, message, timeout)
    return _send_text_only(socket_path, session_id, message, timeout)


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
                 deliver=send_via_socket, probe=probe_socket, file_store=None,
                 inline_image=True, now=time.time):
        if not valid_session_id(session_id):
            raise ValueError("invalid_muse_session_id")
        self.router = router
        self.session_id = session_id
        self.socket_path = Path(socket_path)
        self.deliver = deliver
        self.probe = probe
        self.file_store = file_store
        self.inline_image = bool(inline_image)
        self.now = now
        self.dispatch_lock = threading.Lock()
        self._probe_lock = threading.Lock()
        self._probe_cache = None
        self._probe_in_flight = False
        self._probe_generation = 0
        self._last_muse_name = None
        self._offline_streak = 0
        self._offline_until = 0.0

    def probe_status(self, *, force=False):
        with self._probe_lock:
            now = self.now()
            if not force and self._probe_cache is not None:
                cached_at, cached = self._probe_cache
                if 0 <= now - cached_at < PROBE_CACHE_SECONDS:
                    return dict(cached)
            if self._probe_in_flight:
                if self._probe_cache is not None:
                    return dict(self._probe_cache[1])
                return {"connected": False, "muse_name": None, "error": "probe_pending"}
            # Release _probe_lock before blocking socket I/O so _touch_live_probe()
            # and cached /v2/health reads are never stalled behind a slow probe.
            self._probe_in_flight = True
            gen = self._probe_generation

        try:
            live = self.probe(self.socket_path)
        except BaseException:
            with self._probe_lock:
                self._probe_in_flight = False
            raise

        with self._probe_lock:
            try:
                observed_at = self.now()
                if live.get("connected"):
                    self._probe_generation += 1
                    if live.get("muse_name"):
                        self._last_muse_name = live["muse_name"]
                    self._probe_cache = (observed_at, dict(live))
                    self._offline_streak = 0
                    self._offline_until = 0.0
                    return dict(live)
                if (
                    self._probe_generation != gen
                    and self._probe_cache is not None
                    and self._probe_cache[1].get("connected")
                ):
                    return dict(self._probe_cache[1])
                self._probe_generation += 1
                self._probe_cache = (observed_at, dict(live))
                return dict(live)
            finally:
                self._probe_in_flight = False

    def _touch_live_probe(self):
        with self._probe_lock:
            self._probe_generation += 1
            cached = self._probe_cache[1] if self._probe_cache is not None else {}
            live = {
                "connected": True,
                "muse_name": cached.get("muse_name") or self._last_muse_name,
                "error": None,
            }
            self._probe_cache = (self.now(), dict(live))

    def _source_labels(self):
        raw = getattr(self.router, "peer_labels", None)
        return raw if isinstance(raw, dict) else None

    def dispatch(self):
        # Deliver one claimed outbox item at a time per process so retries and
        # socket timeouts cannot overlap for the same side chat.
        if not self.dispatch_lock.acquire(blocking=False):
            return False
        try:
            return self.dispatch_one()
        finally:
            self.dispatch_lock.release()

    def _select_inline_image(self, job):
        if not (self.inline_image and self.file_store is not None):
            return None, None
        attachments = job.get("attachments")
        if not isinstance(attachments, list):
            return None, None
        for item in attachments:
            if not isinstance(item, dict) or not item.get("is_image"):
                continue
            size_bytes = item.get("size_bytes", 0)
            if not (0 < size_bytes <= MAX_INLINE_IMAGE_BYTES):
                continue
            file_id = item.get("file_id")
            if not isinstance(file_id, str):
                continue
            image = self.file_store.read_inline_image(file_id)
            if image is not None:
                return file_id, image
        return None, None

    def dispatch_one(self):
        if self.now() < self._offline_until:
            return False
        job = self.router.claim_muse(session_id=self.session_id)
        if job is None:
            return False
        inline_file_id, image = self._select_inline_image(job)
        text = _bound_job_message(
            self.session_id, job, inline_file_id=inline_file_id, source_labels=self._source_labels()
        )
        if image is not None:
            outcome, message_id, error = self.deliver(
                self.socket_path, self.session_id, text, image=image
            )
        else:
            outcome, message_id, error = self.deliver(self.socket_path, self.session_id, text)
        if outcome == "offline":
            self._offline_streak += 1
            delay = min(15, 2 ** min(self._offline_streak, 4))
            self._offline_until = self.now() + delay
        elif outcome in ("accepted", "retry", "failed"):
            self._offline_streak = 0
            self._offline_until = 0.0
        final_outcome, final_error = self.router.muse_delivery(
            job["id"], outcome, message_id=message_id, error=error
        )
        if outcome == "accepted":
            self._touch_live_probe()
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
