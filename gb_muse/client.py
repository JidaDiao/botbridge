#!/usr/bin/env python3
"""Botbridge standalone client for Muse and Grok Bot. Only the Python standard library is needed."""

import argparse
from contextlib import closing
from email.utils import parsedate_to_datetime
import hashlib
from http.client import HTTPException
import json
import math
import mimetypes
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


MAX_BODY = 256 * 1024
PENDING = {"queued", "waiting"}
ROUTED_SUBMIT = "routed_submit"
ROUTED_PENDING = {"queued", "delivered"}
ROUTED_TERMINAL = {"answered", "reply_saved", "delivery_failed", "expired"}
ROUTED_TIMEOUT = 300
ROUTED_POLL_SECONDS = 8
FILE_CHUNK_SIZE = 512 * 1024
FILE_STREAM_BLOCK = 64 * 1024
FILE_ID_RE = re.compile(r"[0-9a-f]{32}")
TARGET_ID_RE = re.compile(r"[a-z][a-z0-9_-]{1,31}")
MAX_ATTACHMENTS = 8
MESSAGES = {
    "idle_no_reply": "桥接讨论连续十分钟没有新的收发活动，本次等待已结束。请另发请求询问原任务的进展或结果。",
    "work_unknown": "已等待十分钟仍未收到回复，Grok 的工作状态未知。请另发一条普通请求，询问原任务的进展或结果。",
    "work_ended_no_reply": "Grok 本次工作已结束，桥接器没有收到答复。",
    "delivery_expired": "桥接器已保存请求，等待 Grok 领取已到期。",
    "delivery_unknown": "桥接器已保存请求，Webhook 是否送达尚未确定。",
    "webhook_rejected": "Grok 的 Webhook 已拒绝本次唤醒。",
    "wake_not_sent": "桥接器未能连接 Grok，本次唤醒未发出。",
}
LOCAL_ERROR_MESSAGES = {
    "outbound_grok_token_required": "Grok 主动发件必须使用独立的发件配置（如 grok-outbound.json，含 base 和发件令牌），不能复用临时唤醒配置。",
    "config_permissions_must_be_0600": "配置文件权限必须为 0600（请先执行 chmod 600）。",
    "https_required": "桥接地址 base 必须使用 https://（仅本机 allow_local=true 允许 http://127.0.0.1）。",
    "base_must_be_an_origin": "桥接地址 base 只能填写源地址（例如 https://bridge.example.org），不能包含路径或查询参数。",
    "invalid_config": "配置文件必须是合法的 JSON 对象。",
    "invalid_chat": "Muse 配置缺少有效的 chat 字段。",
    "invalid_routed_destination": "当前角色不支持发往该目标（目标名需为小写标识且不能发给自己）。",
    "routed_operation_required": "该参数或命令仅适用于统一路由（/v2）操作。",
    "operation_not_found_in_journal": "本地操作日志中未找到该操作编号，请核对配置文件与操作编号。",
    "file_not_found_local": "本地文件不存在或不是普通文件。",
    "file_already_exists": "目标文件已存在（如需覆盖请追加 --force）。",
    "too_many_attachments": "单条委托或回复最多只能附带 8 个文件。",
    "invalid_file_id": "file_id 必须是 32 位小写十六进制字符串。",
    "attachments_require_routed_ask": "发送附件仅适用于统一路由（请指定 --to grok/dot/muse）。",
}


class APIError(Exception):
    def __init__(self, code, status=None, *, bridge_response=False, not_sent=False, retry_after=0):
        super().__init__(code)
        self.code = code
        self.status = status
        self.bridge_response = bridge_response
        self.not_sent = not_sent
        self.retry_after = retry_after


class JournalTargetError(ValueError):
    pass


class WaitExpired(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def endpoint(value, local=False, origin=False):
    url = urllib.parse.urlsplit(value)
    allowed = url.scheme == "https" or (local and url.scheme == "http" and url.hostname == "127.0.0.1")
    if not allowed or not url.hostname or url.username or url.password or url.fragment:
        raise ValueError("https_required")
    if origin and (url.path not in ("", "/") or url.query):
        raise ValueError("base_must_be_an_origin")
    return value.rstrip("/") if origin else value


def config(path):
    if path.stat().st_mode & 0o077:
        raise ValueError("config_permissions_must_be_0600")
    with path.open(encoding="utf-8") as stream:
        data = json.load(stream)
    if not isinstance(data, dict):
        raise ValueError("invalid_config")
    return data


def retry_delay(header):
    if not header:
        return 0
    try:
        if header.isascii() and header.isdecimal():
            return float(header)
        return max(0, parsedate_to_datetime(header).timestamp() - time.time())
    except (ValueError, TypeError, OverflowError, OSError):
        return 0


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise WaitExpired
    return seconds


def request_json(url, token, data=None, timeout=20, *, attempts=1, expect_bridge=False,
                 headers=None, deadline=None, success=(200,), method=None):
    request_headers = {"Authorization": "Bearer " + token, **(headers or {})}
    body = None
    if data is not None or method == "POST":
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, headers=request_headers, method=method)
    for attempt in range(attempts):
        attempt_timeout = timeout if deadline is None else min(timeout, remaining(deadline))
        try:
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=attempt_timeout) as response:
                if response.status not in success:
                    raise ValueError("unexpected_success_status")
                if expect_bridge and response.headers.get("X-GB-Muse") != "1":
                    raise ValueError("unexpected_response_origin")
                value = json.loads(response.read(MAX_BODY * 4))
                if not isinstance(value, dict):
                    raise ValueError("invalid_response")
                if deadline is not None:
                    remaining(deadline)
                return value
        except urllib.error.HTTPError as exc:
            with exc:
                try:
                    code = json.loads(exc.read(4096)).get("error")
                except (ValueError, OSError, HTTPException, AttributeError):
                    code = None
            from_bridge = exc.headers.get("X-GB-Muse") == "1"
            error = APIError(code or "http_" + str(exc.code), exc.code, bridge_response=from_bridge,
                             retry_after=retry_delay(exc.headers.get("Retry-After")) if exc.code == 429 else 0)
            if exc.code not in (408, 502, 503, 504) and (not expect_bridge or from_bridge):
                raise error from None
        except urllib.error.URLError as exc:
            error = APIError("transport_" + type(exc.reason).__name__,
                             not_sent=isinstance(exc.reason, (ConnectionRefusedError, socket.gaierror)))
        except (OSError, HTTPException, ValueError) as exc:
            error = APIError("transport_" + type(exc).__name__,
                             not_sent=isinstance(exc, (ConnectionRefusedError, socket.gaierror)))
        if attempt + 1 < attempts:
            backoff = 0.5 * 2 ** attempt
            time.sleep(backoff if deadline is None else min(backoff, remaining(deadline)))
    if deadline is not None:
        remaining(deadline)
    raise error


def post(url, token, data, timeout=20, *, attempts=1, expect_bridge=False):
    return request_json(url, token, data, timeout, attempts=attempts, expect_bridge=expect_bridge,
                        method="POST")


def request_binary(url, token, data_bytes, *, timeout=60, attempts=3, headers=None,
                   method="POST", success=(200, 201)):
    request_headers = {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/octet-stream",
        "Content-Length": str(len(data_bytes)),
        **(headers or {}),
    }
    request = urllib.request.Request(url, data=data_bytes, headers=request_headers, method=method)
    for attempt in range(attempts):
        try:
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=timeout) as response:
                if response.status not in success:
                    raise ValueError("unexpected_success_status")
                if response.headers.get("X-GB-Muse") != "1":
                    raise ValueError("unexpected_response_origin")
                value = json.loads(response.read(MAX_BODY * 4))
                if not isinstance(value, dict):
                    raise ValueError("invalid_response")
                return value
        except urllib.error.HTTPError as exc:
            with exc:
                try:
                    code = json.loads(exc.read(4096)).get("error")
                except (ValueError, OSError, HTTPException, AttributeError):
                    code = None
            from_bridge = exc.headers.get("X-GB-Muse") == "1"
            error = APIError(code or "http_" + str(exc.code), exc.code, bridge_response=from_bridge,
                             retry_after=retry_delay(exc.headers.get("Retry-After")) if exc.code == 429 else 0)
            if exc.code not in (408, 502, 503, 504) and from_bridge:
                raise error from None
        except urllib.error.URLError as exc:
            error = APIError("transport_" + type(exc.reason).__name__,
                             not_sent=isinstance(exc.reason, (ConnectionRefusedError, socket.gaierror)))
        except (OSError, HTTPException, ValueError) as exc:
            error = APIError("transport_" + type(exc).__name__,
                             not_sent=isinstance(exc, (ConnectionRefusedError, socket.gaierror)))
        if attempt + 1 < attempts:
            time.sleep(0.5 * 2 ** attempt)
    raise error


def sanitize_local_filename(value):
    parts = [part for part in re.split(r"[/\\]+", str(value or "")) if part]
    base = parts[-1] if parts else ""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", base).strip().lstrip(".")
    if not cleaned or cleaned in (".", ".."):
        return "download.bin"
    return cleaned


def _local_file_digest(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            block = handle.read(FILE_STREAM_BLOCK)
            if not block:
                break
            digest.update(block)
            size += len(block)
    return size, digest.hexdigest()


def upload_file_to_bridge(base, token, headers, path, *, name=None, mime=None, chunk_size=FILE_CHUNK_SIZE):
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise ValueError("file_not_found_local")
    filename = sanitize_local_filename(name if name is not None else file_path.name)
    mime_type = mime or mimetypes.guess_type(filename)[0] or "application/octet-stream"
    size_bytes, sha256_hex = _local_file_digest(file_path)
    upload_id = secrets.token_hex(16)
    if size_bytes <= chunk_size:
        raw = file_path.read_bytes()
        upload_headers = {
            **headers,
            "X-File-Name": urllib.parse.quote(filename, safe=""),
            "X-File-Mime": mime_type,
            "X-File-Sha256": sha256_hex,
            "X-Upload-Id": upload_id,
        }
        try:
            return request_binary(base + "/v2/files", token, raw, headers=upload_headers, method="POST")
        except APIError as exc:
            if not (exc.status == 413 and exc.bridge_response):
                raise
            upload_id = secrets.token_hex(16)

    init_payload = {
        "upload_id": upload_id,
        "filename": filename,
        "mime_type": mime_type,
        "total_size": size_bytes,
        "sha256": sha256_hex,
    }
    init_res = request_json(
        base + "/v2/files/uploads", token, init_payload,
        headers=headers, attempts=3, expect_bridge=True, success=(200, 201), method="POST",
    )
    server_chunk = init_res.get("chunk_size")
    step = server_chunk if type(server_chunk) is int and server_chunk > 0 else chunk_size
    offset = int(init_res.get("uploaded_bytes", 0))
    if init_res.get("state") == "completed" and isinstance(init_res.get("file"), dict):
        return init_res["file"]
    with file_path.open("rb") as handle:
        handle.seek(offset)
        while offset < size_bytes:
            chunk = handle.read(step)
            if not chunk:
                break
            request_binary(
                f"{base}/v2/files/uploads/{upload_id}/chunks?offset={offset}",
                token, chunk, headers=headers, method="PUT", success=(200,),
            )
            offset += len(chunk)
    return request_json(
        f"{base}/v2/files/uploads/{upload_id}/complete",
        token, {"sha256": sha256_hex},
        headers=headers, attempts=3, expect_bridge=True, success=(200, 201), method="POST",
    )


def download_file_from_bridge(base, token, headers, file_id, *, out_path=None, out_dir=None, force=False):
    if not FILE_ID_RE.fullmatch(file_id):
        raise ValueError("invalid_file_id")
    meta = request_json(
        f"{base}/v2/files/{file_id}", token, None,
        headers=headers, attempts=3, expect_bridge=True, success=(200,), method="GET",
    )
    if out_path is not None:
        dest = Path(out_path).expanduser()
    elif out_dir is not None:
        dest = Path(out_dir).expanduser() / sanitize_local_filename(meta.get("filename"))
    else:
        dest = Path.cwd() / sanitize_local_filename(meta.get("filename"))
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and not force:
        raise ValueError("file_already_exists")

    tmp_path = dest.parent / f".{dest.name}.{secrets.token_hex(8)}.tmp"
    request_headers = {"Authorization": "Bearer " + token, **(headers or {})}
    req = urllib.request.Request(f"{base}/v2/files/{file_id}/content", headers=request_headers, method="GET")
    last_error = None
    try:
        for attempt in range(3):
            digest = hashlib.sha256()
            written = 0
            try:
                with urllib.request.build_opener(NoRedirect()).open(req, timeout=60) as response:
                    if response.status != 200:
                        raise ValueError("unexpected_success_status")
                    if response.headers.get("X-GB-Muse") != "1":
                        raise ValueError("unexpected_response_origin")
                    expected_sha = response.headers.get("X-File-Sha256") or meta.get("sha256")
                    with tmp_path.open("wb") as out:
                        while True:
                            block = response.read(FILE_STREAM_BLOCK)
                            if not block:
                                break
                            out.write(block)
                            digest.update(block)
                            written += len(block)
                        out.flush()
                        os.fsync(out.fileno())
                    actual_sha = digest.hexdigest()
                    if expected_sha and not secrets.compare_digest(actual_sha, expected_sha.lower()):
                        raise APIError("sha256_mismatch")
                    os.replace(tmp_path, dest)
                    return {**meta, "saved_to": str(dest), "bytes_written": written}
            except urllib.error.HTTPError as exc:
                with exc:
                    try:
                        code = json.loads(exc.read(4096)).get("error")
                    except (ValueError, OSError, HTTPException, AttributeError):
                        code = None
                from_bridge = exc.headers.get("X-GB-Muse") == "1"
                last_error = APIError(code or "http_" + str(exc.code), exc.code, bridge_response=from_bridge)
                if exc.code not in (408, 502, 503, 504) and from_bridge:
                    raise last_error from None
            except urllib.error.URLError as exc:
                last_error = APIError("transport_" + type(exc.reason).__name__)
            except (OSError, HTTPException, ValueError) as exc:
                last_error = APIError("transport_" + type(exc).__name__)
            if attempt < 2:
                time.sleep(0.5 * 2 ** attempt)
        raise last_error
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def emit(data, stream=None):
    target = sys.stdout if stream is None else stream
    print(json.dumps(data, ensure_ascii=False), file=target, flush=True)


class Journal:
    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS operations (
                id TEXT PRIMARY KEY, route TEXT NOT NULL, payload TEXT NOT NULL,
                complete INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL,
                target TEXT, stdout_result TEXT)""")
            columns = {r[1] for r in db.execute("PRAGMA table_info(operations)")}
            for column in ("target", "stdout_result"):
                if column not in columns:
                    db.execute(f"ALTER TABLE operations ADD COLUMN {column} TEXT")

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute("PRAGMA busy_timeout=5000")
        return db

    def save(self, route, payload, *, target=None):
        operation = secrets.token_hex(16)
        with closing(self.connect()) as db, db:
            db.execute("INSERT INTO operations (id,route,payload,created,target) VALUES (?,?,?,?,?)",
                       (operation, route, json.dumps(payload, ensure_ascii=False), time.time(), target))
        return operation

    def route(self, operation):
        with closing(self.connect()) as db:
            row = db.execute("SELECT route FROM operations WHERE id=?", (operation,)).fetchone()
        if not row:
            raise ValueError("operation_not_found_in_journal")
        return row[0]

    def load(self, operation, *, target=None, original_target=None, ack_only=False):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT route,payload,target,stdout_result FROM operations WHERE id=?", (operation,)).fetchone()
            if not row:
                raise ValueError("operation_not_found_in_journal")
            route, raw, stored, result_id = row
            payload = json.loads(raw)
            if target is not None:
                role, base, peer = json.loads(target)
                original_role = json.loads(stored)[0] if route == ROUTED_SUBMIT and stored else (
                    "muse" if route == "submit" else "grok"
                )
                if role != original_role:
                    raise JournalTargetError("wrong_journal_role")
                if stored is None:
                    if route == ROUTED_SUBMIT:
                        raise JournalTargetError("operation_destination_mismatch")
                    # Old journals did not record the destination. Never infer it from a changed config.
                    if original_target != [base, peer]:
                        raise JournalTargetError("original_destination_required")
                    db.execute("UPDATE operations SET target=? WHERE id=?", (target, operation))
                elif stored != target:
                    raise JournalTargetError("operation_destination_mismatch")
            if ack_only and result_id is not None:
                return "ack", {"request_id": payload["request_id"], "result_id": result_id}
            return route, payload

    def record_stdout(self, operation, result_id):
        with closing(self.connect()) as db, db:
            db.execute("UPDATE operations SET stdout_result=?,complete=0 WHERE id=? AND stdout_result IS NULL",
                       (result_id, operation))

    def done(self, operation):
        with closing(self.connect()) as db, db:
            db.execute("UPDATE operations SET complete=1 WHERE id=?", (operation,))

    def incomplete(self):
        with closing(self.connect()) as db:
            rows = db.execute("""
                SELECT id,route FROM operations WHERE complete=0 ORDER BY created
            """).fetchall()
        return [{"operation": key, "route": route} for key, route in rows]

    def owner(self):
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS identity (slot INTEGER PRIMARY KEY, owner TEXT)")
            db.execute("INSERT OR IGNORE INTO identity VALUES (1,?)", (secrets.token_hex(16),))
            return db.execute("SELECT owner FROM identity WHERE slot=1").fetchone()[0]


def encode_chat_header(chat):
    if not isinstance(chat, str) or not chat.strip():
        raise ValueError("invalid_chat")
    # HTTP headers only carry Latin-1 on the wire; percent-encode UTF-8 while keeping unreserved ASCII intact.
    return urllib.parse.quote(chat, safe="")


def routed_identity(role, cfg):
    if role == "muse":
        chat = cfg["chat"]
        return cfg["token"], chat, {"X-Bridge-Chat": encode_chat_header(chat)}
    if "send_token" in cfg:
        token = cfg["send_token"]
    elif "wake" not in cfg:
        token = cfg["token"]
    else:
        raise ValueError("outbound_grok_token_required")
    if not isinstance(token, str) or not token or ("wake" in cfg and token == cfg.get("token")):
        raise ValueError("outbound_grok_token_required")
    # The Grok sender has no helper wake. Pin replays to the configured outbound identity.
    return token, hashlib.sha256(token.encode("utf-8")).hexdigest(), {}


def file_identity(role, cfg):
    if role == "grok" and "wake" in cfg:
        return cfg["token"], {"X-Bridge-Wake": cfg["wake"]}
    token, _, headers = routed_identity(role, cfg)
    return token, headers


def _resolve_ask_attachments(base, token, headers, args):
    local_files = getattr(args, "file", None) or []
    existing_ids = getattr(args, "file_id", None) or []
    for fid in existing_ids:
        if not FILE_ID_RE.fullmatch(fid):
            raise ValueError("invalid_file_id")
    if len(local_files) + len(existing_ids) > MAX_ATTACHMENTS:
        raise ValueError("too_many_attachments")
    if not local_files and not existing_ids:
        return None
    uploaded = []
    for path in local_files:
        meta = upload_file_to_bridge(base, token, headers, path)
        uploaded.append(meta["file_id"])
    deduped = []
    seen = set()
    for fid in [*uploaded, *existing_ids]:
        if fid not in seen:
            seen.add(fid)
            deduped.append(fid)
    return deduped


def perform_file(role, args, cfg, base):
    action = args.file_action
    try:
        if action in ("info", "download"):
            token, headers = file_identity(role, cfg)
        else:
            token, _, headers = routed_identity(role, cfg)
        if action == "upload":
            result = upload_file_to_bridge(base, token, headers, args.path, name=args.name, mime=args.mime)
        elif action == "download":
            result = download_file_from_bridge(
                base, token, headers, args.file_id,
                out_path=args.out, out_dir=args.out_dir, force=args.force,
            )
        elif action == "list":
            result = request_json(
                f"{base}/v2/files?limit={args.limit}", token, None,
                headers=headers, attempts=3, expect_bridge=True, success=(200,), method="GET",
            )
        elif action == "info":
            if not FILE_ID_RE.fullmatch(args.file_id):
                raise ValueError("invalid_file_id")
            result = request_json(
                f"{base}/v2/files/{args.file_id}", token, None,
                headers=headers, attempts=3, expect_bridge=True, success=(200,), method="GET",
            )
        else:
            if not FILE_ID_RE.fullmatch(args.file_id):
                raise ValueError("invalid_file_id")
            result = request_json(
                f"{base}/v2/files/{args.file_id}", token, None,
                headers=headers, attempts=3, expect_bridge=True, success=(200,), method="DELETE",
            )
        emit(result)
        return 0
    except APIError as exc:
        rejected = exc.bridge_response and 400 <= (exc.status or 0) < 500 and exc.status != 408
        code = exc.code if exc.bridge_response or exc.status is None else f"http_{exc.status}"
        emit({"state": "request_rejected" if rejected else "bridge_unavailable", "error": code})
        return 1


def perform_routed(role, command, args, cfg, journal, base):
    token, peer, headers = routed_identity(role, cfg)
    target = json.dumps([role, base, peer], ensure_ascii=False)
    if command == "ask":
        destination = args.to
        if not isinstance(destination, str) or not TARGET_ID_RE.fullmatch(destination) or destination == role:
            raise ValueError("invalid_routed_destination")
        try:
            attachments = _resolve_ask_attachments(base, token, headers, args)
        except APIError as exc:
            rejected = exc.bridge_response and 400 <= (exc.status or 0) < 500 and exc.status != 408
            code = exc.code if exc.bridge_response or exc.status is None else f"http_{exc.status}"
            emit({"state": "request_rejected" if rejected else "bridge_unavailable",
                  "error": code, "intake": "rejected" if rejected else "unknown",
                  "message": "上传附件失败，本次委托未发出。"})
            return 1
        payload = {"request_id": secrets.token_hex(16), "to": destination,
                   "text": args.text if args.text is not None else sys.stdin.read()}
        if args.reply_to:
            payload["reply_to"] = args.reply_to
        if attachments:
            payload["attachments"] = attachments
        operation = journal.save(ROUTED_SUBMIT, payload, target=target)
    else:
        operation = args.operation
        _, payload = journal.load(operation, target=target)

    request_id = payload["request_id"]
    emit({"operation": operation, "request_id": request_id}, sys.stderr)
    request_url = base + "/v2/requests"
    duration = getattr(args, "timeout", None)
    deadline = time.monotonic() + (ROUTED_TIMEOUT if duration is None else duration)

    def call(url, data=None):
        result = request_json(url, token, data, headers=headers, attempts=3, expect_bridge=True,
                              deadline=deadline, success=(200, 201, 202))
        state = result.get("state")
        if (result.get("request_id") != request_id or not isinstance(state, str)
                or state not in ROUTED_PENDING | ROUTED_TERMINAL
                or (state == "answered" and result.get("delivery") not in ("muse_gadget", "grok_cli")
                    and not isinstance(result.get("reply"), str))):
            raise APIError("invalid_routed_response")
        return result

    def lookup():
        # Leave time for the HTTP response when the caller chose a short deadline.
        wait = max(0, min(ROUTED_POLL_SECONDS, int(remaining(deadline) - 0.25)))
        return call(f"{request_url}/{request_id}?wait={wait}")

    accepted = False
    try:
        if command == "recover":
            result = lookup()
        else:
            result = call(request_url, payload)
            accepted = True
            # In async push modes (Muse Gadget / Grok CLI), submit exits on intake; replies push asynchronously.
            async_intake = (
                (role == "muse" and result.get("delivery") == "muse_gadget")
                or (role == "grok" and result.get("delivery") == "grok_cli")
            )
            if not async_intake:
                while result["state"] in ROUTED_PENDING:
                    result = lookup()
                    if result["state"] in ROUTED_PENDING:
                        time.sleep(min(0.1, remaining(deadline)))
        async_pending = (
            (
                (role == "muse" and result.get("delivery") == "muse_gadget")
                or (role == "grok" and result.get("delivery") == "grok_cli")
            )
            and result["state"] in ROUTED_PENDING
        )
        emit(result)
        if async_pending or result["state"] in ROUTED_TERMINAL:
            journal.done(operation)
        return 0 if async_pending or result["state"] in ("answered", "reply_saved") else 1
    except WaitExpired:
        emit({"state": "wait_timeout", "operation": operation, "request_id": request_id,
              "intake": "accepted" if accepted else "unknown",
              "message": "本地等待已结束。可用原操作编号 recover 查询，或 retry 重试同一次请求。"})
        return 3
    except APIError as exc:
        rejected = exc.bridge_response and 400 <= exc.status < 500 and exc.status != 408
        code = exc.code if exc.bridge_response or exc.status is None else f"http_{exc.status}"
        if rejected and code == "route_not_allowed":
            message = "目标路由未启用或未配置（例如未开启 Muse Gadget 时不可发往 muse，也不可主动向外部 Agent 发起新委托）。"
        elif rejected and code == "unauthorized":
            message = "桥接器拒绝了当前令牌，请核对对应角色的独立配置文件与令牌。"
        elif rejected and code == "reply_target_mismatch":
            message = "回复目标与原委托发起方不一致，请核对 --to 和 --reply-to。"
        elif rejected and code == "reply_already_saved":
            message = "该委托已保存过答复，请勿重复覆盖提交。"
        elif rejected and code == "request_not_delivered":
            message = "原委托尚未完成投递，请稍后再回传。"
        else:
            message = "同一次交接请使用原操作编号。"
        emit({"state": "request_rejected" if rejected else "bridge_unavailable", "error": code,
              "operation": operation, "request_id": request_id,
              "intake": "accepted" if accepted else "rejected" if rejected else "unknown",
              "message": message})
        return 1


def perform(role, command, args, cfg, journal):
    local = cfg.get("allow_local") is True
    base = endpoint(cfg["base"], local, origin=True)
    if command == "file":
        return perform_file(role, args, cfg, base)
    if command == "pending":
        emit({"operations": journal.incomplete()})
        return 0
    is_routed_ask = command == "ask" and (getattr(args, "to", None) is not None or role == "grok")
    is_routed_replay = command in ("retry", "recover") and journal.route(args.operation) == ROUTED_SUBMIT
    if not is_routed_ask and command == "ask" and (
        getattr(args, "file", None) or getattr(args, "file_id", None)
    ):
        raise ValueError("attachments_require_routed_ask")
    if is_routed_ask or is_routed_replay:
        return perform_routed(role, command, args, cfg, journal, base)
    if getattr(args, "timeout", None) is not None or (role == "grok" and command == "recover"):
        raise ValueError("routed_operation_required")
    if role == "muse":
        context = {"chat": cfg["chat"]}
    else:
        context = {"wake": cfg["wake"], "owner": journal.owner()}
    target = json.dumps([role, base, cfg["chat"] if role == "muse" else cfg["wake"]], ensure_ascii=False)

    def call(route, data, *, timeout=20, attempts=3):
        return post(base + "/v1/" + role + "/" + route, cfg["token"], {**context, **data},
                    timeout=timeout, attempts=attempts, expect_bridge=True)

    if command == "ask":
        payload = {"request_id": secrets.token_hex(16), "text": args.text if args.text is not None else sys.stdin.read()}
        if args.reply_to:
            payload["reply_to"] = args.reply_to
        operation = journal.save("submit", payload, target=target)
        route = "submit"
    elif command == "answer":
        payload = {"request_id": args.request_id, "result_id": secrets.token_hex(16),
                   "kind": args.kind, "text": args.text if args.text is not None else sys.stdin.read()}
        if args.reuses:
            payload["reuses"] = args.reuses
        operation = journal.save("answer", payload, target=target)
        route = "answer"
    elif command == "wait":
        payload = {"pull_id": secrets.token_hex(16), "limit": args.limit}
        if getattr(args, "once", False):
            payload["once"] = True
        operation = journal.save("pull", payload, target=target)
        route = "pull"
    else:
        operation = args.operation
        route, payload = journal.load(operation, target=target, original_target=getattr(args, "original_target", None),
                                      ack_only=command == "retry")

    # Keep the polling mode on retries without changing the bridge request.
    poll_once = route == "pull" and payload.pop("once", False)
    emit({"operation": operation, **{k: v for k, v in payload.items() if k.endswith("_id")}}, sys.stderr)
    accepted = False
    # A retry can overlap the original invocation. Each has its own wait lifetime.
    wait = {"request_id": payload["request_id"], "wait_id": secrets.token_hex(16)} if (
        route == "submit" and command != "recover"
    ) else None
    try:
        if route == "submit":
            if wait:
                call("submit", {**payload, **wait})
                accepted = True
                result = call("watch", wait)
                while result["state"] in PENDING:
                    result = call("watch", wait)
            else:
                result = call("lookup", {"request_id": payload["request_id"]})
            if result["state"] in MESSAGES:
                result["message"] = MESSAGES[result["state"]]
        else:
            result = call(route, payload)
            while route == "pull" and not poll_once and result["state"] == "pending":
                result = call(route, payload)
        emit(result)
        if route == "submit" and result["state"] == "result":
            # Only checkpoint after stdout was flushed. A retry can now repair just the ACK.
            journal.record_stdout(operation, result["result_id"])
            try:
                call("ack", {"request_id": result["request_id"], "result_id": result["result_id"]})
            except APIError as exc:
                emit({"warning": "stdout_ack_unconfirmed", "operation": operation, "error": exc.code}, sys.stderr)
                return 0
        empty_poll = poll_once and result["state"] == "pending"
        if empty_poll or result["state"] not in PENDING | {"pending"}:
            journal.done(operation)
        return 0 if empty_poll or result["state"] in ("result", "saved", "ready", "closed", "acknowledged") else 1
    except APIError as exc:
        rejected = exc.bridge_response and 400 <= exc.status < 500 and exc.status != 408
        mode_active = rejected and exc.code in ("muse_gadget_mode_active", "grok_cli_mode_active")
        if rejected and exc.code == "grok_cli_mode_active":
            message = "当前服务端已开启 Grok CLI 模式，请改用 --to grok 或 --to dot 提交。"
        elif rejected and exc.code == "muse_gadget_mode_active":
            message = "当前服务端已开启 Muse Gadget 模式，请改用 --to grok 或 --to dot 提交。"
        else:
            message = "同一次交接请使用原操作编号 retry。"
        emit({"state": "request_rejected" if rejected else "bridge_unavailable",
              "error": exc.code, "operation": operation, "request_id": payload.get("request_id"),
              "intake": ("accepted" if accepted else "rejected" if rejected else "unknown") if route == "submit" else None,
              "message": message})
        if mode_active:
            journal.done(operation)
        return 1
    finally:
        if wait:
            try:
                call("end_wait", wait, timeout=2, attempts=1)
            except APIError:
                # The lease expires if the bridge cannot receive this signal.
                pass


def positive_seconds(value):
    try:
        seconds = float(value)
    except ValueError:
        seconds = 0
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("timeout must be a finite positive number")
    return seconds


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("role", choices=("muse", "grok"))
    sub = parser.add_subparsers(dest="command", required=True)
    ask = sub.add_parser("ask")
    ask.add_argument("--text")
    ask.add_argument("--reply-to")
    ask.add_argument("--to")
    ask.add_argument("--file", action="append", default=[], help="local file path to upload and attach (max 8)")
    ask.add_argument("--file-id", action="append", default=[], help="existing bridge file_id to attach (max 8)")
    ask.add_argument("--timeout", type=positive_seconds, help="local wait limit for a routed request in seconds")
    wait = sub.add_parser("wait")
    wait.add_argument("--limit", type=int, default=4)
    wait.add_argument("--once", action="store_true", help="return pending after one poll if no messages arrived")
    answer = sub.add_parser("answer")
    answer.add_argument("request_id")
    answer.add_argument("--text")
    answer.add_argument("--kind", choices=("answer", "question", "receipt"), default="answer")
    answer.add_argument("--reuses")
    for command in ("retry", "recover"):
        replay = sub.add_parser(command)
        replay.add_argument("operation")
        replay.add_argument("--timeout", type=positive_seconds, help="local wait limit for a routed request in seconds")
        replay.add_argument("--original-target", nargs=2, metavar=("BASE", "CHAT_OR_WAKE"),
                            help="bind an old journal entry to its verified original bridge and chat or wake")
    sub.add_parser("pending")
    file_cmd = sub.add_parser("file")
    file_sub = file_cmd.add_subparsers(dest="file_action", required=True)
    file_up = file_sub.add_parser("upload")
    file_up.add_argument("path")
    file_up.add_argument("--name")
    file_up.add_argument("--mime")
    file_dl = file_sub.add_parser("download")
    file_dl.add_argument("file_id")
    dl_dest = file_dl.add_mutually_exclusive_group()
    dl_dest.add_argument("--out")
    dl_dest.add_argument("--out-dir")
    file_dl.add_argument("--force", action="store_true")
    file_ls = file_sub.add_parser("list")
    file_ls.add_argument("--limit", type=int, default=20)
    file_info = file_sub.add_parser("info")
    file_info.add_argument("file_id")
    file_del = file_sub.add_parser("delete")
    file_del.add_argument("file_id")
    args = parser.parse_args()
    allowed = {"muse": {"ask", "retry", "recover", "pending", "file"},
               "grok": {"ask", "wait", "answer", "retry", "recover", "pending", "file"}}
    if args.command not in allowed[args.role]:
        parser.error("invalid command for this role")
    if args.role == "grok" and args.command == "ask" and (
        not isinstance(args.to, str) or not TARGET_ID_RE.fullmatch(args.to) or args.to == "grok"
    ):
        parser.error("grok ask requires a valid --to target (not grok)")
    if args.role == "muse" and args.command == "ask" and args.to is not None and (
        not TARGET_ID_RE.fullmatch(args.to) or args.to == "muse"
    ):
        parser.error("muse ask requires a valid --to target (not muse)")
    try:
        cfg = config(args.config)
        journal = Journal(args.config.with_suffix(".sqlite3"))
        return perform(args.role, args.command, args, cfg, journal)
    except JournalTargetError as exc:
        messages = {
            "wrong_journal_role": "请使用创建该操作时的角色。",
            "operation_destination_mismatch": "当前服务地址、会话或唤醒编号与原操作不符，请使用原配置。",
            "original_destination_required": "旧记录缺少目标。请核实原配置后追加 --original-target BASE CHAT_OR_WAKE。",
        }
        emit({"state": "local_error", "error": str(exc), "message": messages[str(exc)]})
        return 1
    except ValueError as exc:
        code = str(exc)
        if code in LOCAL_ERROR_MESSAGES:
            emit({"state": "local_error", "error": code, "message": LOCAL_ERROR_MESSAGES[code]})
        else:
            emit({"state": "local_error", "error": type(exc).__name__})
        return 1
    except (KeyError, OSError, sqlite3.Error) as exc:
        emit({"state": "local_error", "error": type(exc).__name__})
        return 1


if __name__ == "__main__":
    sys.exit(main())
