"""Local CLI transport for delivering bridge messages to Grok Bot via `gbot`."""

import json
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time


LOG = logging.getLogger("gb_muse.grok_cli_adapter")
DEFAULT_COMMAND = "gbot"
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")
SECRET_PATTERNS = (
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r'(?i)(["\']?)\b(token|secret|key|authorization|cookie|x-anyrun-port-token|x-api-key|api[-_]?key)\b\1\s*[:=]\s*(["\']?)[^\s,;\"\']{6,}\3'),
)
MAX_MESSAGE_BYTES = 60 * 1024
TRUNCATION_SUFFIX = "\n\n[正文过长已截断，完整内容请查桥接账本]"
SEND_TIMEOUT = 65.0
THREAD_TIMEOUT = 20.0
PROBE_TIMEOUT = 20.0
PROBE_CACHE_SECONDS = 120.0
PROBE_INTERVAL_SECONDS = 90.0
PROBE_RETRY_INTERVAL_SECONDS = 15.0
PROBE_RECOVERY_INTERVAL_SECONDS = 30.0
PROBE_FAILURE_THRESHOLD = 2
THREAD_RECONCILE_LIMIT = 120
SOURCE_LABELS = {"muse": "Muse", "dot": "Dot"}
CANONICAL_HEADER_RE = re.compile(r"^\[来源：([^\r\n\]]+)\] (\[[^\r\n\]]+\] \[request_id：[0-9a-f]{32}\])$")
REPLY_LABELS = {
    "answer": "答复",
    "question": "反问",
    "receipt": "回执",
    "late_answer": "晚到答复",
    "late_question": "晚到反问",
    "late_receipt": "晚到回执",
}
OFFLINE_CODES = {
    "EXPIRED_DESCRIPTOR",
    "MISSING_SAFE_STORAGE_KEY",
    "EMPTY_ENTRIES",
    "AMBIGUOUS_ENTRIES",
    "INVALID_ENTRY",
    "UNSUPPORTED_VERSION",
    "UNSUPPORTED_CREDENTIALS",
    "ACCOUNT_CHANGED",
    "MISSING_ENCRYPTED_PAYLOAD",
    "ENOENT",
    "EACCES",
}
OFFLINE_MARKERS = (
    "cursor_access_token",
    "keychain",
    "secret service",
    "secret-tool",
    "safestorage",
    "no matching credentials",
    "active account changed",
    "not signed in",
    "not logged in",
    "econnrefused",
    "enotfound",
    "eai_again",
    "enetunreach",
    "ehostunreach",
    "hibernat",
    "failed: 401",
    "status 401",
    "http 401",
    "unauthorized",
)
RETRY_MARKERS = (
    "fetch failed",
    "etimedout",
    "econnreset",
    "epipe",
    "socket",
    "aborted",
    "timeout",
    "timed out",
    "rate limit",
    "too many requests",
    "failed: 417",
    "failed: 425",
    "failed: 429",
    "failed: 500",
    "failed: 502",
    "failed: 503",
    "failed: 504",
    "status 429",
    "status 500",
    "status 502",
    "status 503",
    "status 504",
)
PERMANENT_SEND_STATUS = re.compile(r"SendGrokBotUserMessage\s+failed:\s*(400|403|404|422)\b", re.IGNORECASE)
PERMANENT_MARKERS = (
    "sendgrokbotusermessage refused",
    "no bot or group matches",
    "ambiguous",
    "not permitted",
    "send requires the live gateway",
)
HARD_PROBE_ERRORS = {
    "FileNotFoundError",
    "PermissionError",
    "target_not_found",
    "target_ambiguous",
    "invalid_bot_list",
    *OFFLINE_CODES,
}
HARD_PROBE_MARKERS = (
    "cursor_access_token",
    "keychain",
    "secret service",
    "secret-tool",
    "safestorage",
    "no matching credentials",
    "active account changed",
    "not signed in",
    "not logged in",
    "failed: 401",
    "status 401",
    "http 401",
    "unauthorized",
    "failed: 403",
    "status 403",
    "http 403",
    "forbidden",
    "enoent",
    "eacces",
    "cannot find module",
    "no such file",
    "command not found",
)
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _hard_probe_marker(error):
    if not isinstance(error, str) or not error:
        return None
    if error in HARD_PROBE_ERRORS:
        return error
    lowered = error.lower()
    for marker in HARD_PROBE_MARKERS:
        if marker in lowered:
            return marker
    return None


def _is_hard_probe_failure(error):
    return _hard_probe_marker(error) is not None


def valid_target(value):
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    return (
        bool(stripped)
        and stripped == value
        and len(value) <= 128
        and not value.startswith("-")
        and CONTROL_CHARS.search(value) is None
    )


def valid_command(value):
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    return bool(stripped) and stripped == value and len(value) <= 512 and CONTROL_CHARS.search(value) is None


def resolve_command(command=DEFAULT_COMMAND):
    if command == DEFAULT_COMMAND:
        found = shutil.which(DEFAULT_COMMAND)
        if found:
            return found
        candidate = Path.home() / ".local" / "bin" / DEFAULT_COMMAND
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        return DEFAULT_COMMAND
    return str(Path(command).expanduser())


def same_target(left, right):
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if UUID_RE.fullmatch(left) and UUID_RE.fullmatch(right):
        return left.lower() == right.lower()
    return left == right


def _redact_text(value, *, redact=()):
    text = CONTROL_CHARS.sub(" ", str(value or "")).strip()
    for secret in redact:
        if not isinstance(secret, str):
            continue
        needle = secret.strip()
        if len(needle) < 3 or needle == DEFAULT_COMMAND:
            continue
        text = re.sub(re.escape(needle), "[redacted]", text, flags=re.IGNORECASE)
    text = SECRET_PATTERNS[0].sub(lambda match: f"{match.group(1)} [redacted]", text)
    text = SECRET_PATTERNS[1].sub(lambda match: f"{match.group(2)} [redacted]", text)
    return text


def _clean_error(value, default="grok_cli_error", *, redact=()):
    return (_redact_text(value, redact=redact) or default)[:120]


def _cli_env():
    env = dict(os.environ)
    # Prevent gbot from prepending Codex thread-sender instructions when invoked by the bridge.
    env.pop("CODEX_THREAD_ID", None)
    return env


def header_line(job, *, source_labels=None):
    """Build the canonical first-line header used for both delivery and thread reconciliation."""
    labels = {**source_labels, **SOURCE_LABELS} if source_labels else SOURCE_LABELS
    source = job["source"]
    source_label = labels.get(source, source)
    request_id = job["request_id"]
    kind = job["kind"]
    if kind == "request":
        return f"[来源：{source_label}] [新委托] [request_id：{request_id}]"
    if kind == "reply":
        reply_kind = job.get("reply_kind") or "answer"
        label = REPLY_LABELS.get(reply_kind, "答复")
        return f"[来源：{source_label}] [{label}] [request_id：{request_id}]"
    reason = job.get("reply_kind") or "failed"
    tag = "投递超时" if reason == "expired" else "投递失败"
    return f"[来源：{source_label}] [{tag}] [request_id：{request_id}]"


def _format_size(size_bytes):
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KiB"
    return f"{size_bytes / (1024 * 1024):.1f} MiB"


def _format_attachments(attachments):
    if not attachments:
        return ""
    lines = [f"[附件（{len(attachments)} 个）："]
    for item in attachments:
        file_id = item["file_id"]
        filename = item.get("filename") or "file.bin"
        mime_type = item.get("mime_type") or "application/octet-stream"
        size_text = _format_size(int(item.get("size_bytes", 0)))
        lines.append(f"- {filename} (file_id: {file_id}, {size_text}, {mime_type})")
        lines.append(
            f"  下载：python3 client.py --config <GROK_OUTBOUND_CONFIG> grok file download {file_id} --out ./{filename}"
        )
    lines.append("]")
    return "\n".join(lines)


def _message_parts(job, *, source_labels=None):
    """Split an outbound Grok Bot message into (prefix, body, suffix) so truncation only trims body."""
    header = header_line(job, source_labels=source_labels)
    source = job["source"]
    request_id = job["request_id"]
    kind = job["kind"]
    attachment_block = _format_attachments(job.get("attachments"))
    if kind == "request":
        lines = [header]
        if job.get("reply_to"):
            lines.append(f"[关联原请求：{job['reply_to']}]")
        prefix = "\n".join(lines) + "\n"
        parts = []
        if attachment_block:
            parts.append(attachment_block)
        parts.append(
            f"[回传说明：完成后请通过 Botbridge 客户端（client.py）使用 grok-outbound.json 回复，"
            f"携带 --to {source} --reply-to {request_id}]"
        )
        suffix = "\n\n" + "\n\n".join(parts)
        return prefix, job["text"], suffix
    if kind == "reply":
        reply_kind = job.get("reply_kind") or "answer"
        prefix = f"{header}\n"
        parts = []
        if attachment_block:
            parts.append(attachment_block)
        if reply_kind in ("question", "late_question"):
            parts.append(f"[补充说明：如需继续补充或追问，可携带 --to {source} --reply-to {request_id}]")
        suffix = ("\n\n" + "\n\n".join(parts)) if parts else ""
        return prefix, job["text"], suffix
    return f"{header}\n", job["text"], ""


def format_message(job, *, source_labels=None):
    """Format an outbound Grok Bot main-thread message with explicit origin and request ID."""
    prefix, body, suffix = _message_parts(job, source_labels=source_labels)
    return f"{prefix}{body}{suffix}"


def _truncate_utf8_body(prefix, body, suffix):
    low, high = 0, len(body)
    best = f"{prefix}{TRUNCATION_SUFFIX}{suffix}"
    while low <= high:
        mid = (low + high) // 2
        candidate = f"{prefix}{body[:mid]}{TRUNCATION_SUFFIX}{suffix}"
        if len(candidate.encode("utf-8")) <= MAX_MESSAGE_BYTES:
            best = candidate
            low = mid + 1
        else:
            high = mid - 1
    return best


def _bound_message(message):
    if len(message.encode("utf-8")) <= MAX_MESSAGE_BYTES:
        return message
    return _truncate_utf8_body("", message, "")


def _bound_job_message(job, *, source_labels=None):
    """Bound an outbound job message to MAX_MESSAGE_BYTES while preserving header and reply instructions."""
    prefix, body, suffix = _message_parts(job, source_labels=source_labels)
    message = f"{prefix}{body}{suffix}"
    if len(message.encode("utf-8")) <= MAX_MESSAGE_BYTES:
        return message
    if len((prefix + TRUNCATION_SUFFIX + suffix).encode("utf-8")) > MAX_MESSAGE_BYTES:
        return _bound_message(message)
    return _truncate_utf8_body(prefix, body, suffix)


def _parse_json_stdout(stdout):
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        # Some Node wrappers may print notices before the final JSON line; scan trailing lines.
        for line in reversed(text.splitlines()):
            candidate = line.strip()
            if not candidate:
                continue
            try:
                return json.loads(candidate)
            except ValueError:
                continue
        return None


def _classify_rejected(payload, stderr_text="", *, redact=()):
    code = payload.get("code") if isinstance(payload, dict) else None
    reason_field = payload.get("reason") if isinstance(payload, dict) else None
    raw_error = (payload.get("error") if isinstance(payload, dict) else None) or stderr_text or "grok_cli_rejected"
    # Match classification markers against the full, untruncated error output before truncating for storage.
    parts = []
    if isinstance(payload, dict) and payload.get("error"):
        parts.append(str(payload["error"]))
    if stderr_text:
        parts.append(str(stderr_text))
    full_text = CONTROL_CHARS.sub(" ", " ".join(parts) or str(raw_error)).strip()
    lowered = full_text.lower()
    cleaned = _clean_error(raw_error, default="grok_cli_rejected", redact=redact)

    if isinstance(code, str) and code in OFFLINE_CODES:
        return "offline", None, _clean_error(code, redact=redact)
    if reason_field == "usage":
        return "failed", None, cleaned
    if isinstance(payload, dict) and (payload.get("refused") or payload.get("failureCode")):
        return "failed", None, cleaned
    if any(marker in lowered for marker in OFFLINE_MARKERS):
        return "offline", None, cleaned
    if PERMANENT_SEND_STATUS.search(full_text) or any(marker in lowered for marker in PERMANENT_MARKERS):
        return "failed", None, cleaned
    if any(marker in lowered for marker in RETRY_MARKERS):
        return "retry", None, cleaned
    return "failed", None, cleaned


def _resolve_target_from_list(entries, target):
    if not isinstance(entries, list):
        return None, "invalid_bot_list"
    valid = [entry for entry in entries if isinstance(entry, dict) and isinstance(entry.get("id"), str)]
    if UUID_RE.fullmatch(target):
        lowered_id = target.lower()
        exact_id = [entry for entry in valid if entry["id"].lower() == lowered_id]
    else:
        exact_id = [entry for entry in valid if entry.get("id") == target]
    if len(exact_id) == 1:
        return exact_id[0], None
    exact_name = [entry for entry in valid if entry.get("name") == target]
    if len(exact_name) == 1:
        return exact_name[0], None
    if len(exact_name) > 1:
        return None, "target_ambiguous"
    lowered = target.lower()
    ci_name = [entry for entry in valid if isinstance(entry.get("name"), str) and entry["name"].lower() == lowered]
    if len(ci_name) == 1:
        return ci_name[0], None
    if len(ci_name) > 1:
        return None, "target_ambiguous"
    return None, "target_not_found"


def _matches_expected_header(content, expected_header):
    if not isinstance(content, str) or not isinstance(expected_header, str):
        return False
    stripped = content.lstrip()
    if not stripped:
        return False
    first = stripped.split("\n", 1)[0].rstrip("\r")
    if first == expected_header:
        return True
    # Match canonical peer headers even if a peer's label was renamed or the peer was disabled
    # while an uncertain delivery is still reconciling, without allowing Muse/Dot cross-matches.
    expected_match = CANONICAL_HEADER_RE.fullmatch(expected_header)
    actual_match = CANONICAL_HEADER_RE.fullmatch(first)
    if expected_match and actual_match and expected_match.group(2) == actual_match.group(2):
        expected_src = expected_match.group(1)
        actual_src = actual_match.group(1)
        if expected_src not in ("Muse", "Dot") and actual_src not in ("Muse", "Dot"):
            return True
    return False


def send_via_cli(command, target, message, *, timeout=SEND_TIMEOUT):
    """Send one message via `gbot send --gateway --no-history --json` and classify the receipt."""
    executable = resolve_command(command)
    redact = (target, command, executable)
    argv = [
        executable, "send", "--gateway", "--no-history", "--json",
        "--", target, _bound_message(message),
    ]
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_cli_env(),
            check=False,
        )
    except (FileNotFoundError, PermissionError) as exc:
        return "offline", None, type(exc).__name__
    except subprocess.TimeoutExpired:
        # Process timed out after starting transmission: never resend blindly.
        return "unknown", None, "send_timeout"
    except OSError as exc:
        return "offline", None, type(exc).__name__

    payload = _parse_json_stdout(completed.stdout)
    if not isinstance(payload, dict):
        combined = f"{completed.stderr or ''} {completed.stdout or ''}".strip()
        lowered = combined.lower()
        if any(marker in lowered for marker in ("enoent", "eacces", "cannot find module", "no such file", "command not found")):
            return "offline", None, _clean_error(combined, default=f"cli_exit_{completed.returncode}", redact=redact)
        # Cannot determine whether the prompt left the process before crash/corrupt output.
        return "unknown", None, _clean_error(combined, default="invalid_cli_output", redact=redact)

    delivery = payload.get("delivery")
    if completed.returncode == 0 and delivery == "accepted":
        returned_id = payload.get("id")
        if UUID_RE.fullmatch(target) and isinstance(returned_id, str) and returned_id.lower() != target.lower():
            return "failed", None, "target_id_mismatch"
        message_id = payload.get("messageId")
        if isinstance(message_id, str) and message_id:
            return "accepted", message_id, None
        return "unknown", None, "missing_message_id"

    if delivery == "unknown":
        return "unknown", None, _clean_error(payload.get("error"), default="delivery_unknown", redact=redact)

    if delivery == "rejected":
        return _classify_rejected(payload, completed.stderr, redact=redact)

    # Unexpected exitCode/delivery combination: avoid blind resend.
    return "unknown", None, _clean_error(payload.get("error") or completed.stderr, default="delivery_unknown", redact=redact)


def _run_thread_reconcile(executable, command, target, expected_header, *, after_id=None, timeout=THREAD_TIMEOUT):
    redact = (target, command, executable)
    argv = [executable, "thread", "--gateway", "--no-history"]
    if after_id is not None:
        argv.extend(["--after", after_id])
    argv.extend(["--limit", str(THREAD_RECONCILE_LIMIT), "--json", "--", target])
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_cli_env(),
            check=False,
        )
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired, OSError) as exc:
        return "error", None, type(exc).__name__

    payload = _parse_json_stdout(completed.stdout)
    if completed.returncode != 0 or not isinstance(payload, dict):
        detail = payload.get("error") if isinstance(payload, dict) else (completed.stderr or completed.stdout)
        return "error", None, _clean_error(detail, default=f"thread_exit_{completed.returncode}", redact=redact)

    transcript = payload.get("transcript")
    entries = transcript.get("entries") if isinstance(transcript, dict) else None
    if not isinstance(entries, list):
        return "error", None, "invalid_thread_response"

    for entry in reversed(entries):
        if not isinstance(entry, dict):
            continue
        if entry.get("kind") != "message" or entry.get("role") != "user":
            continue
        content = entry.get("content")
        if _matches_expected_header(content, expected_header):
            entry_id = entry.get("id")
            return "found", entry_id if isinstance(entry_id, str) and entry_id else None, None
    return "not_found", None, None


def reconcile_via_cli(command, target, expected_header, *, after_id=None, timeout=THREAD_TIMEOUT):
    """Read-only check via `gbot thread --gateway --json` to confirm an uncertain delivery."""
    executable = resolve_command(command)
    if (
        isinstance(after_id, str)
        and bool(after_id.strip())
        and not after_id.startswith("-")
        and CONTROL_CHARS.search(after_id) is None
    ):
        state, message_id, error = _run_thread_reconcile(
            executable, command, target, expected_header,
            after_id=after_id, timeout=timeout,
        )
        if state == "found":
            return state, message_id, error
    return _run_thread_reconcile(
        executable, command, target, expected_header,
        after_id=None, timeout=timeout,
    )


def probe_cli(command, target, *, timeout=PROBE_TIMEOUT):
    """Non-invasively check live gateway reachability and target bot resolution."""
    executable = resolve_command(command)
    redact = (target, command, executable)
    argv = [executable, "bots", "list", "--gateway", "--json"]
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_cli_env(),
            check=False,
        )
    except (FileNotFoundError, PermissionError) as exc:
        return {"connected": False, "bot_id": None, "bot_name": None, "error": type(exc).__name__}
    except subprocess.TimeoutExpired:
        return {"connected": False, "bot_id": None, "bot_name": None, "error": "probe_timeout"}
    except OSError as exc:
        return {"connected": False, "bot_id": None, "bot_name": None, "error": type(exc).__name__}

    payload = _parse_json_stdout(completed.stdout)
    if completed.returncode != 0:
        code = payload.get("code") if isinstance(payload, dict) else None
        if isinstance(code, str) and code in OFFLINE_CODES:
            return {
                "connected": False,
                "bot_id": None,
                "bot_name": None,
                "error": _clean_error(code, redact=redact),
            }
        parts = []
        if isinstance(payload, dict) and payload.get("error"):
            parts.append(str(payload["error"]))
        if completed.stderr:
            parts.append(str(completed.stderr))
        if completed.stdout:
            parts.append(str(completed.stdout))
        redacted_full = _redact_text(" ".join(parts), redact=redact)
        detail = (payload.get("error") if isinstance(payload, dict) else None) or completed.stderr or completed.stdout
        cleaned = _clean_error(detail, default=f"probe_exit_{completed.returncode}", redact=redact)
        marker = _hard_probe_marker(redacted_full)
        if marker is not None and not _is_hard_probe_failure(cleaned):
            cleaned = f"{marker}: {cleaned}"[:120]
        return {
            "connected": False,
            "bot_id": None,
            "bot_name": None,
            "error": cleaned,
        }

    matched, err = _resolve_target_from_list(payload, target)
    if matched is None:
        return {"connected": False, "bot_id": None, "bot_name": None, "error": err}
    name = matched.get("name")
    return {
        "connected": True,
        "bot_id": matched.get("id"),
        "bot_name": name if isinstance(name, str) and name else None,
        "error": None,
    }


class GrokCliAdapter:
    def __init__(
        self,
        router,
        target,
        *,
        command=DEFAULT_COMMAND,
        deliver=send_via_cli,
        reconcile=reconcile_via_cli,
        probe=probe_cli,
        now=time.time,
    ):
        if not valid_target(target):
            raise ValueError("invalid_grok_cli_target")
        if not valid_command(command):
            raise ValueError("invalid_grok_cli_command")
        self.router = router
        self.target = target
        self.command = command
        self.deliver = deliver
        self.reconcile = reconcile
        self.probe = probe
        self.now = now
        self.dispatch_lock = threading.Lock()
        self._probe_lock = threading.Lock()
        self._probe_cache = None
        self._last_connected_probe = None
        self._consecutive_probe_failures = 0
        self._probe_in_flight = False
        self._probe_generation = 0
        self._offline_streak = 0
        self._offline_until = 0.0

    def _persist_probe(self, live):
        if self.router is None:
            return
        try:
            self.router.record_grok_cli_probe(
                connected=bool(live.get("connected")),
                bot_name=live.get("bot_name"),
                error=live.get("error"),
            )
        except Exception:
            LOG.warning("grok_cli_probe_persist_failed")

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
                return {"connected": False, "bot_id": None, "bot_name": None, "error": "probe_pending"}
            # Release _probe_lock before blocking CLI I/O so _touch_live_probe() and
            # cached /v2/health reads are never stalled behind a 20s probe timeout.
            self._probe_in_flight = True
            gen = self._probe_generation

        try:
            live = self.probe(self.command, self.target)
        except BaseException:
            with self._probe_lock:
                self._probe_in_flight = False
            raise

        with self._probe_lock:
            try:
                observed_at = self.now()
                if live.get("connected"):
                    self._probe_generation += 1
                    self._consecutive_probe_failures = 0
                    self._offline_streak = 0
                    self._offline_until = 0.0
                    effective = dict(live)
                    self._last_connected_probe = dict(effective)
                elif self._probe_generation != gen and self._probe_cache is not None:
                    # A live send succeeded while this probe was in flight; keep fresher online state.
                    return dict(self._probe_cache[1])
                else:
                    error = live.get("error")
                    # Hard local/auth/target failures surface immediately; transient network
                    # blips require consecutive failures before flipping an online bot offline.
                    if _is_hard_probe_failure(error) or self._last_connected_probe is None:
                        self._consecutive_probe_failures = PROBE_FAILURE_THRESHOLD
                        self._last_connected_probe = None
                        effective = dict(live)
                    else:
                        self._consecutive_probe_failures += 1
                        if self._consecutive_probe_failures < PROBE_FAILURE_THRESHOLD:
                            LOG.info("grok_cli_probe_transient_failure count=%s error=%s",
                                     self._consecutive_probe_failures, error or "unavailable")
                            effective = dict(self._last_connected_probe)
                        else:
                            self._last_connected_probe = None
                            effective = dict(live)
                    self._probe_generation += 1
                self._probe_cache = (observed_at, dict(effective))
                self._persist_probe(effective)
                return dict(effective)
            finally:
                self._probe_in_flight = False

    def probe_if_due(self):
        """Return cached online status within PROBE_INTERVAL_SECONDS unless debouncing or due."""
        with self._probe_lock:
            if self._probe_cache is not None:
                cached_at, cached = self._probe_cache
                if (
                    cached.get("connected")
                    and self._consecutive_probe_failures == 0
                    and 0 <= self.now() - cached_at < PROBE_INTERVAL_SECONDS
                ):
                    return dict(cached)
        return self.probe_status(force=True)

    def next_probe_interval(self):
        with self._probe_lock:
            if 0 < self._consecutive_probe_failures < PROBE_FAILURE_THRESHOLD:
                return PROBE_RETRY_INTERVAL_SECONDS
            if self._probe_cache is not None and not self._probe_cache[1].get("connected"):
                return PROBE_RECOVERY_INTERVAL_SECONDS
            return PROBE_INTERVAL_SECONDS

    def _source_labels(self):
        raw = getattr(self.router, "peer_labels", None)
        return raw if isinstance(raw, dict) else None

    def dispatch(self):
        # Deliver one queued send and reconcile one uncertain item at a time per process
        # so retries cannot overlap for the same target conversation.
        if not self.dispatch_lock.acquire(blocking=False):
            return False
        try:
            reconciled = self.reconcile_one()
            delivered = self.dispatch_one()
            return reconciled or delivered
        finally:
            self.dispatch_lock.release()

    def _touch_live_probe(self):
        # Successful live gateway delivery proves reachability and keeps dashboard probe_at fresh
        # during long sequential send batches.
        with self._probe_lock:
            self._probe_generation += 1
            cached = self._probe_cache[1] if self._probe_cache is not None else {}
            previous = self._last_connected_probe or {}
            live = {
                "connected": True,
                "bot_id": cached.get("bot_id") or previous.get("bot_id"),
                "bot_name": cached.get("bot_name") or previous.get("bot_name"),
                "error": None,
            }
            self._consecutive_probe_failures = 0
            self._offline_streak = 0
            self._offline_until = 0.0
            self._last_connected_probe = dict(live)
            self._probe_cache = (self.now(), dict(live))
            self._persist_probe(live)

    def dispatch_one(self):
        if self.now() < self._offline_until:
            return False
        job = self.router.claim_grok_cli(target=self.target)
        if job is None:
            return False
        text = _bound_job_message(job, source_labels=self._source_labels())
        outcome, message_id, error = self.deliver(self.command, self.target, text)
        final_outcome, final_error = self.router.grok_cli_delivery(
            job["id"], outcome, message_id=message_id, error=error
        )
        if outcome == "offline":
            self._offline_streak += 1
            self._offline_until = self.now() + min(15, 2 ** min(self._offline_streak, 4))
        elif outcome in ("accepted", "retry", "failed", "unknown"):
            self._offline_streak = 0
            self._offline_until = 0.0
        if outcome == "accepted":
            self._touch_live_probe()
        if final_outcome == "accepted":
            LOG.info("grok_cli_delivery_accepted request=%s kind=%s source=%s",
                     job["request_id"], job["kind"], job["source"])
        elif final_outcome == "uncertain":
            LOG.warning("grok_cli_delivery_uncertain request=%s kind=%s error=%s",
                        job["request_id"], job["kind"], final_error or "delivery_unknown")
        elif final_outcome == "failed":
            LOG.warning("grok_cli_delivery_failed request=%s kind=%s error=%s",
                        job["request_id"], job["kind"], final_error or "failed")
        elif final_outcome is not None:
            LOG.warning("grok_cli_delivery_retry request=%s kind=%s outcome=%s error=%s",
                        job["request_id"], job["kind"], final_outcome, final_error or final_outcome)
        return True

    def reconcile_one(self):
        job = self.router.claim_grok_cli_reconcile(target=self.target)
        if job is None:
            return False
        expected = header_line(job, source_labels=self._source_labels())
        if self.reconcile is reconcile_via_cli:
            getter = getattr(self.router, "last_grok_cli_message_id", None)
            after_id = getter(self.target) if callable(getter) else None
            state, message_id, error = self.reconcile(
                self.command, self.target, expected, after_id=after_id
            )
        else:
            state, message_id, error = self.reconcile(self.command, self.target, expected)
        final_outcome, final_error = self.router.grok_cli_reconcile(
            job["id"], state, message_id=message_id, error=error
        )
        if final_outcome == "accepted":
            self._touch_live_probe()
            LOG.info("grok_cli_reconciled request=%s kind=%s source=%s",
                     job["request_id"], job["kind"], job["source"])
        elif final_outcome == "failed":
            LOG.warning("grok_cli_delivery_failed request=%s kind=%s error=%s",
                        job["request_id"], job["kind"], final_error or "delivery_unknown")
        return True

    def health(self):
        live = self.probe_status()
        queue = self.router.grok_cli_queue_health() if self.router else {
            "queued": 0, "uncertain": 0, "oldest_seconds": None,
            "last_error": None, "last_error_at": None, "last_delivered_at": None,
        }
        return {
            "enabled": True,
            "connected": bool(live.get("connected")),
            "bot_name": live.get("bot_name"),
            "error": live.get("error"),
            **queue,
        }
