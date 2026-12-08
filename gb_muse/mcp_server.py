"""Local stdio MCP server for external coding agents (Codex, Claude Code, Antigravity)."""

import argparse
import base64
from http.client import HTTPException
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from .client import (
    APIError,
    FILE_ID_RE,
    FILE_STREAM_BLOCK,
    MAX_ATTACHMENTS,
    NoRedirect,
    config,
    download_file_from_bridge,
    endpoint,
    request_json,
    upload_file_to_bridge,
)
from .files import MAX_INLINE_IMAGE_BYTES, MAX_MCP_READ_BYTES, decode_utf8_slice
from .ledger import Rejected
from .router import BUILTIN_AGENTS, PEER_ID_RE, RESERVED_PEER_IDS


LOG = logging.getLogger("gb_muse.mcp_server")
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
SERVER_INFO = {"name": "botbridge", "version": "1.0.0"}
CAPABILITIES = {"tools": {}}
MAX_STDIN_LINE = 2 * 1024 * 1024
MAX_BATCH = 8
MAX_WAIT_SECONDS = 120.0
POLL_STEP_SECONDS = 8
TEXT_LIMIT = 32 * 1024
NON_TEXT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

INSTRUCTIONS = (
    "你已通过 Botbridge MCP 接入，可主动向 muse、grok、dot 三方发起委托或追问并获取答复，"
    "也可以通过文件工具收发附件。send_request 默认 wait_seconds=0 会立即返回 request_id"
    "（适合并行询问多方），单次提问可传 wait_seconds=15..60 短等，或后续用 get_result / "
    "list_requests 查询进展与晚到答复。"
)

ERROR_MESSAGES = {
    "config_permissions_must_be_0600": "配置文件权限必须为 0600（请先执行 chmod 600）。",
    "https_required": "桥接地址 base 必须使用 https://（仅 allow_local=true 允许 http://127.0.0.1）。",
    "base_must_be_an_origin": "桥接地址 base 只能填写源地址，不能包含路径或查询参数。",
    "invalid_config": "配置文件必须是合法的 JSON 对象且只包含 base/token/peer/allow_local。",
    "invalid_token": "配置文件缺少有效的 ASCII token。",
    "invalid_peer_name": "配置中的 peer 名称不合法或使用了保留名称。",
    "peer_identity_mismatch": "本地配置的 peer 与服务端令牌绑定的身份不一致，请核对配置与令牌。",
    "peer_identity_required": "当前令牌不是有效的外部 Coding Agent（peer）令牌，请勿混用 Muse/Grok 令牌。",
    "file_not_found_local": "本地文件不存在或不是普通文件。",
    "file_not_readable_local": "本地文件不可读，请检查文件权限。",
    "invalid_mime_type": "mime 类型无效或包含控制字符。",
    "file_already_exists": "目标文件已存在（如需覆盖请设置 force=true）。",
    "too_many_attachments": "单次委托最多只能附带 8 个文件。",
    "invalid_file_id": "file_id 必须是 32 位小写十六进制字符串。",
    "invalid_request_id": "request_id / reply_to 必须是 32 位小写十六进制字符串。",
    "invalid_download_destination": "download_file 必须且只能提供非空白的 out_path 或 out_dir 之一。",
    "route_not_allowed": "目标路由未启用（例如服务端未开启 Muse Gadget 时不可发往 muse）。",
    "unauthorized": "桥接器拒绝了当前令牌，请核对本地配置或服务端 peers 配置。",
    "request_not_found": "未找到对应的请求记录。",
    "files_disabled": "服务端未启用文件互传功能。",
    "offset_out_of_range": "读取偏移量超出了文件大小。",
    "not_an_image": "该文件不是受支持的图片类型。",
    "image_too_large": "图片超过 2 MiB 内嵌上限，请改用 download_file 下载到本地查看。",
    "invalid_content_range": "服务端返回的 Content-Range 响应头或分段长度与请求不匹配。",
    "range_not_supported": "代理或服务端未按 Range 分片返回，请减小读取偏移或改用 download_file。",
    "max_bytes_too_small": "max_bytes 过小，无法在当前偏移下完整解码哪怕一个 UTF-8 字符。",
    "sha256_mismatch": "文件内容 SHA-256 校验失败，请重试或改用 download_file 核验。",
}


def _object_schema(properties, required=()):
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": False,
    }


def _tool(name, description, properties, required=(), *, read_only=False, destructive=False, idempotent=False):
    return {
        "name": name,
        "description": description,
        "inputSchema": _object_schema(properties, required),
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "openWorldHint": False,
            "idempotentHint": idempotent,
        },
    }


ID_SCHEMA = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
TARGET_SCHEMA = {"type": "string", "enum": ["muse", "grok", "dot"]}
WAIT_SCHEMA = {"type": "number", "minimum": 0, "maximum": MAX_WAIT_SECONDS}

TOOLS = (
    _tool(
        "get_status",
        "Check your Botbridge peer identity, online/queue status of muse/grok/dot, and file storage limits.",
        {},
        read_only=True,
        idempotent=True,
    ),
    _tool(
        "send_request",
        (
            "Send a new request or follow-up (reply_to) to muse, grok, or dot. wait_seconds=0 returns "
            "immediately with request_id. For idempotent retries, upload files first with upload_file "
            "and pass a fixed request_id + file_ids. Delivered async requests (muse_gadget, grok_cli, "
            "dot) have no reply deadline; legacy Grok webhook/helper requests expire at deadline."
        ),
        {
            "to": TARGET_SCHEMA,
            "text": {"type": "string", "minLength": 1, "maxLength": TEXT_LIMIT},
            "reply_to": ID_SCHEMA,
            "file_paths": {"type": "array", "items": {"type": "string", "minLength": 1}, "maxItems": MAX_ATTACHMENTS},
            "file_ids": {"type": "array", "items": ID_SCHEMA, "maxItems": MAX_ATTACHMENTS},
            "request_id": ID_SCHEMA,
            "wait_seconds": WAIT_SCHEMA,
        },
        ("to", "text"),
        idempotent=False,
    ),
    _tool(
        "get_result",
        "Get the current state, reply text, and attachments of an outbound request sent by this peer.",
        {
            "request_id": ID_SCHEMA,
            "wait_seconds": WAIT_SCHEMA,
        },
        ("request_id",),
        read_only=True,
        idempotent=True,
    ),
    _tool(
        "list_requests",
        (
            "List recent outbound requests sent by this peer with text/reply previews for cross-session "
            "recovery (delivered async targets have no reply deadline; legacy Grok webhook/helper "
            "expires at deadline)."
        ),
        {
            "state": {"type": "string", "enum": ["all", "pending", "answered", "failed"]},
            "to": TARGET_SCHEMA,
            "limit": {"type": "integer", "minimum": 1, "maximum": 50},
        },
        read_only=True,
        idempotent=True,
    ),
    _tool(
        "list_files",
        "List active non-expired files in Botbridge file storage.",
        {"limit": {"type": "integer", "minimum": 1, "maximum": 100}},
        read_only=True,
        idempotent=True,
    ),
    _tool(
        "upload_file",
        "Upload a local file (<= 50 MiB, automatic chunked upload) to Botbridge and return its file_id.",
        {
            "path": {"type": "string", "minLength": 1},
            "name": {"type": "string", "minLength": 1, "maxLength": 255},
            "mime": {"type": "string", "minLength": 1, "maxLength": 128},
        },
        ("path",),
    ),
    _tool(
        "download_file",
        "Download a file from Botbridge to a local path or directory and verify SHA-256.",
        {
            "file_id": ID_SCHEMA,
            "out_path": {"type": "string", "minLength": 1},
            "out_dir": {"type": "string", "minLength": 1},
            "force": {"type": "boolean"},
        },
        ("file_id",),
    ),
    _tool(
        "read_file",
        "Read a UTF-8 text slice, base64 slice, or inline image (<= 2 MiB) from Botbridge file storage.",
        {
            "file_id": ID_SCHEMA,
            "mode": {"type": "string", "enum": ["auto", "text", "base64", "image"]},
            "offset": {"type": "integer", "minimum": 0},
            "max_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_MCP_READ_BYTES},
        },
        ("file_id",),
        read_only=True,
        idempotent=True,
    ),
    _tool(
        "delete_file",
        "Delete a file uploaded by this peer from Botbridge file storage.",
        {"file_id": ID_SCHEMA},
        ("file_id",),
        destructive=True,
        idempotent=True,
    ),
)
TOOLS_BY_NAME = {item["name"]: item for item in TOOLS}


class McpError(Exception):
    def __init__(self, message, code=-32602):
        super().__init__(message)
        self.code = code


def _tool_output(result, *, error=False):
    return {
        "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, allow_nan=False)}],
        "structuredContent": result,
        "isError": error,
    }


def _reject_json_constant(_token):
    raise ValueError("invalid_json_constant")


def _is_int(value):
    return type(value) is int


def _is_number(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _resolve_readable_file(raw_path):
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("file_not_found_local")
    local_path = Path(raw_path).expanduser()
    if not local_path.is_file():
        raise ValueError("file_not_found_local")
    if not os.access(local_path, os.R_OK):
        raise ValueError("file_not_readable_local")
    return local_path


def load_peer_config(path):
    cfg = config(path)
    if not cfg.keys() <= {"base", "token", "peer", "allow_local"}:
        raise ValueError("invalid_config")
    allow_local = cfg.get("allow_local", False)
    if type(allow_local) is not bool:
        raise ValueError("invalid_config")
    if "base" not in cfg or not isinstance(cfg["base"], str):
        raise ValueError("https_required")
    base = endpoint(cfg["base"], allow_local, origin=True)
    token = cfg.get("token")
    if (not isinstance(token, str) or not token or not token.isascii()
            or any(ord(ch) <= 32 or ord(ch) == 127 for ch in token)):
        raise ValueError("invalid_token")
    peer = cfg.get("peer")
    if peer is not None:
        if not isinstance(peer, str) or PEER_ID_RE.fullmatch(peer) is None or peer in RESERVED_PEER_IDS:
            raise ValueError("invalid_peer_name")
    return {"base": base, "token": token, "peer": peer}


def _validate_text(value):
    if not isinstance(value, str) or not value.strip() or NON_TEXT_RE.search(value) is not None:
        return False
    try:
        return len(value.encode("utf-8")) <= TEXT_LIMIT
    except UnicodeError:
        return False


class BridgeClient:
    def __init__(self, base, token, *, expected_peer=None, now=time.monotonic, sleep=time.sleep):
        self.base = base
        self.token = token
        self.expected_peer = expected_peer
        self.now = now
        self.sleep = sleep
        self._verified = False

    def _request_json(self, path, data=None, *, method="GET", timeout=20, attempts=3, success=(200,)):
        return request_json(
            self.base + path,
            self.token,
            data,
            timeout=timeout,
            attempts=attempts,
            expect_bridge=True,
            success=success,
            method=method,
        )

    def _fetch_bytes(self, path, *, headers=None, expected_statuses=(200,), max_bytes=None, truncate_to=None):
        req_headers = {"Authorization": "Bearer " + self.token, **(headers or {})}
        req = urllib.request.Request(self.base + path, headers=req_headers, method="GET")
        last_error = None
        for attempt in range(3):
            try:
                with urllib.request.build_opener(NoRedirect()).open(req, timeout=30) as response:
                    if response.status not in expected_statuses:
                        raise ValueError("unexpected_success_status")
                    if response.headers.get("X-GB-Muse") != "1":
                        raise ValueError("unexpected_response_origin")
                    if response.status == 200 and 206 in expected_statuses:
                        # Proxy stripped Range: read only the bounded prefix when safe, or fail fast.
                        if truncate_to is None:
                            raise APIError("range_not_supported")
                        data = response.read(truncate_to)
                    elif max_bytes is not None:
                        data = response.read(max_bytes + 1)
                        if len(data) > max_bytes and response.status != 206:
                            raise Rejected("file_too_large", 413)
                    else:
                        chunks = []
                        while True:
                            block = response.read(FILE_STREAM_BLOCK)
                            if not block:
                                break
                            chunks.append(block)
                        data = b"".join(chunks)
                    lowered_headers = {k.lower(): v for k, v in response.headers.items()}
                    return response.status, lowered_headers, data
            except urllib.error.HTTPError as exc:
                with exc:
                    try:
                        code = json.loads(exc.read(4096)).get("error")
                    except (ValueError, OSError, HTTPException, AttributeError):
                        code = None
                from_bridge = exc.headers.get("X-GB-Muse") == "1"
                last_error = APIError(code or f"http_{exc.code}", exc.code, bridge_response=from_bridge)
                if exc.code not in (408, 502, 503, 504) and from_bridge:
                    raise last_error from None
            except urllib.error.URLError as exc:
                last_error = APIError("transport_" + type(exc.reason).__name__)
            except (OSError, HTTPException, ValueError) as exc:
                last_error = APIError("transport_" + type(exc).__name__)
            if attempt < 2:
                self.sleep(0.5 * 2 ** attempt)
        raise last_error

    def _ensure_identity(self):
        if self._verified:
            return None
        status = self._request_json("/v2/health?view=agents", method="GET")
        self_info = status.get("self") if isinstance(status, dict) else None
        if not isinstance(self_info, dict) or self_info.get("type") != "peer":
            raise ValueError("peer_identity_required")
        if self.expected_peer is not None and self_info.get("id") != self.expected_peer:
            raise ValueError("peer_identity_mismatch")
        self._verified = True
        return status

    def _poll_result(self, request_id, *, wait_seconds, initial=None):
        deadline = self.now() + float(wait_seconds)
        result = initial
        while True:
            if result is not None and result.get("state") not in ("queued", "delivered"):
                return result
            remaining = deadline - self.now()
            if result is not None and remaining <= 0:
                return {**result, "timed_out": True}
            wait = max(0, min(POLL_STEP_SECONDS, int(remaining))) if remaining > 0 else 0
            started = self.now()
            result = self._request_json(
                f"/v2/requests/{request_id}?wait={wait}",
                method="GET",
                timeout=max(5.0, min(20.0, wait + 5.0)),
                attempts=1 if (wait > 0 or remaining < 5.0) else 3,
            )
            if result.get("state") not in ("queued", "delivered"):
                return result
            now_val = self.now()
            remaining = deadline - now_val
            if remaining <= 0:
                return {**result, "timed_out": True}
            if wait == 0 or now_val - started < 0.05:
                self.sleep(min(0.25 if wait == 0 else 0.1, remaining))

    def get_status(self):
        cached = self._ensure_identity()
        if cached is not None:
            return cached
        return self._request_json("/v2/health?view=agents", method="GET")

    def send_request(self, *, to, text, reply_to=None, file_paths=None, file_ids=None,
                     request_id=None, wait_seconds=0):
        if to not in BUILTIN_AGENTS:
            raise ValueError("route_not_allowed")
        if not _validate_text(text):
            raise ValueError("invalid_text")
        if reply_to is not None and FILE_ID_RE.fullmatch(reply_to) is None:
            raise ValueError("invalid_request_id")
        if request_id is not None and FILE_ID_RE.fullmatch(request_id) is None:
            raise ValueError("invalid_request_id")
        if not _is_number(wait_seconds) or not 0 <= wait_seconds <= MAX_WAIT_SECONDS:
            raise ValueError("invalid_wait_seconds")

        raw_paths = [] if file_paths is None else file_paths
        raw_ids = [] if file_ids is None else file_ids
        if not isinstance(raw_paths, list) or not isinstance(raw_ids, list):
            raise ValueError("invalid_attachments")
        if len(raw_paths) + len(raw_ids) > MAX_ATTACHMENTS:
            raise ValueError("too_many_attachments")
        for fid in raw_ids:
            if not isinstance(fid, str) or FILE_ID_RE.fullmatch(fid) is None:
                raise ValueError("invalid_file_id")
        resolved_paths = [_resolve_readable_file(raw_path) for raw_path in raw_paths]

        self._ensure_identity()

        uploaded_ids = []
        for local_path in resolved_paths:
            meta = upload_file_to_bridge(self.base, self.token, {}, local_path)
            uploaded_ids.append(meta["file_id"])

        deduped = []
        seen = set()
        for fid in [*uploaded_ids, *raw_ids]:
            if fid not in seen:
                seen.add(fid)
                deduped.append(fid)

        req_id = request_id or secrets.token_hex(16)
        payload = {"request_id": req_id, "to": to, "text": text}
        if reply_to is not None:
            payload["reply_to"] = reply_to
        if deduped:
            payload["attachments"] = deduped

        try:
            res = self._request_json(
                "/v2/requests", payload, method="POST", success=(200, 201, 202),
            )
        except APIError as exc:
            exc.request_id = req_id
            exc.intake = (
                "rejected"
                if exc.bridge_response and 400 <= (exc.status or 0) < 500 and exc.status != 408
                else "unknown"
            )
            raise
        if float(wait_seconds) > 0 and res.get("state") in ("queued", "delivered"):
            try:
                return self._poll_result(req_id, wait_seconds=wait_seconds, initial=res)
            except APIError as exc:
                return {
                    **res,
                    "request_id": req_id,
                    "intake": "accepted",
                    "timed_out": True,
                    "poll_error": _format_error(exc)["error"],
                    "message": (
                        f"请求已被桥接器受理（request_id={req_id}），但等待期间轮询出错；"
                        "请勿重发，改用 get_result 查询该 request_id。"
                    ),
                }
        return res

    def get_result(self, *, request_id, wait_seconds=0):
        if FILE_ID_RE.fullmatch(request_id) is None:
            raise ValueError("invalid_request_id")
        if not _is_number(wait_seconds) or not 0 <= wait_seconds <= MAX_WAIT_SECONDS:
            raise ValueError("invalid_wait_seconds")
        self._ensure_identity()
        if float(wait_seconds) == 0:
            return self._request_json(f"/v2/requests/{request_id}?wait=0", method="GET")
        return self._poll_result(request_id, wait_seconds=wait_seconds, initial=None)

    def list_requests(self, *, state="all", to=None, limit=20):
        if state not in ("all", "pending", "answered", "failed"):
            raise ValueError("invalid_query")
        if to is not None and to not in BUILTIN_AGENTS:
            raise ValueError("invalid_query")
        if not _is_int(limit) or not 1 <= limit <= 50:
            raise ValueError("invalid_query")
        self._ensure_identity()
        params = {"state": state, "limit": str(limit)}
        if to is not None:
            params["to"] = to
        query = urllib.parse.urlencode(params)
        return self._request_json(f"/v2/requests?{query}", method="GET")

    def list_files(self, *, limit=20):
        if not _is_int(limit) or not 1 <= limit <= 100:
            raise ValueError("invalid_limit")
        self._ensure_identity()
        return self._request_json(f"/v2/files?limit={limit}", method="GET")

    def upload_file(self, *, path, name=None, mime=None):
        if mime is not None and (not isinstance(mime, str) or not mime.strip() or CONTROL_CHAR_RE.search(mime) is not None):
            raise ValueError("invalid_mime_type")
        local_path = _resolve_readable_file(path)
        self._ensure_identity()
        return upload_file_to_bridge(self.base, self.token, {}, local_path, name=name, mime=mime)

    def download_file(self, *, file_id, out_path=None, out_dir=None, force=False):
        if FILE_ID_RE.fullmatch(file_id) is None:
            raise ValueError("invalid_file_id")
        if (out_path is not None) == (out_dir is not None):
            raise ValueError("invalid_download_destination")
        dest_arg = out_path if out_path is not None else out_dir
        if not isinstance(dest_arg, str) or not dest_arg.strip():
            raise ValueError("invalid_download_destination")
        if type(force) is not bool:
            raise ValueError("invalid_force")
        self._ensure_identity()
        return download_file_from_bridge(
            self.base, self.token, {}, file_id, out_path=out_path, out_dir=out_dir, force=force,
        )

    def read_file(self, *, file_id, mode="auto", offset=0, max_bytes=32768):
        if FILE_ID_RE.fullmatch(file_id) is None:
            raise ValueError("invalid_file_id")
        if mode not in ("auto", "text", "base64", "image"):
            raise ValueError("invalid_read_mode")
        if not _is_int(offset) or offset < 0:
            raise ValueError("invalid_offset")
        if not _is_int(max_bytes) or not 1 <= max_bytes <= MAX_MCP_READ_BYTES:
            raise ValueError("invalid_max_bytes")

        self._ensure_identity()
        meta = self._request_json(f"/v2/files/{file_id}", method="GET")
        total = int(meta.get("size_bytes", 0))

        if mode == "auto":
            if meta.get("is_image") and 0 < total <= MAX_INLINE_IMAGE_BYTES and offset == 0:
                effective_mode = "image"
            elif meta.get("is_text"):
                effective_mode = "text"
            else:
                return {
                    "file_id": file_id,
                    "filename": meta.get("filename"),
                    "mime_type": meta.get("mime_type"),
                    "mode": "binary",
                    "size_bytes": total,
                    "sha256": meta.get("sha256"),
                    "is_image": bool(meta.get("is_image")),
                    "message": "该文件为二进制或超过 2 MiB 的图片，请调用 download_file 下载到本地，或显式传 mode='base64' 分片读取。",
                }
        else:
            effective_mode = mode

        if effective_mode == "image":
            if not meta.get("is_image"):
                raise ValueError("not_an_image")
            if total <= 0 or total > MAX_INLINE_IMAGE_BYTES:
                raise ValueError("image_too_large")
            _, resp_headers, raw = self._fetch_bytes(
                f"/v2/files/{file_id}/content",
                expected_statuses=(200,),
                max_bytes=MAX_INLINE_IMAGE_BYTES,
            )
            header_sha = resp_headers.get("x-file-sha256")
            meta_sha = meta.get("sha256")
            if isinstance(header_sha, str) and header_sha and isinstance(meta_sha, str) and meta_sha:
                if not secrets.compare_digest(header_sha.lower(), meta_sha.lower()):
                    raise APIError("sha256_mismatch")
            expected_sha = header_sha or meta_sha
            if isinstance(expected_sha, str) and expected_sha and not secrets.compare_digest(
                hashlib.sha256(raw).hexdigest(), expected_sha.lower()
            ):
                raise APIError("sha256_mismatch")
            compact = {
                "file_id": file_id,
                "filename": meta.get("filename"),
                "mime_type": meta.get("mime_type"),
                "mode": "image",
                "size_bytes": total,
                "sha256": meta.get("sha256"),
            }
            return {
                "_mcp_image": True,
                "data_base64": base64.b64encode(raw).decode("ascii"),
                "mime_type": meta.get("mime_type") or "application/octet-stream",
                "meta": compact,
            }

        if offset > total:
            raise ValueError("offset_out_of_range")

        if total == 0 or offset == total:
            raw = b""
        else:
            end = min(total - 1, offset + max_bytes - 1)
            allow_200 = offset == 0 or offset + max_bytes <= MAX_MCP_READ_BYTES * 4
            status, resp_headers, data = self._fetch_bytes(
                f"/v2/files/{file_id}/content",
                headers={"Range": f"bytes={offset}-{end}"},
                expected_statuses=(200, 206),
                max_bytes=max_bytes,
                truncate_to=min(total, offset + max_bytes) if allow_200 else None,
            )
            if status == 206:
                expected_range = f"bytes {offset}-{end}/{total}"
                if resp_headers.get("content-range") != expected_range or len(data) != end - offset + 1:
                    raise APIError("invalid_content_range")
                raw = data
            else:
                raw = data[offset:offset + max_bytes]

        if effective_mode == "base64":
            next_offset = offset + len(raw)
            return {
                "file_id": file_id,
                "filename": meta.get("filename"),
                "mime_type": meta.get("mime_type"),
                "mode": "base64",
                "offset": offset,
                "bytes_read": len(raw),
                "next_offset": next_offset,
                "total_bytes": total,
                "eof": next_offset >= total,
                "content": base64.b64encode(raw).decode("ascii"),
            }

        decoded, used = decode_utf8_slice(raw, offset=offset, total=total)
        next_offset = offset + len(used)
        return {
            "file_id": file_id,
            "filename": meta.get("filename"),
            "mime_type": meta.get("mime_type"),
            "mode": "text",
            "offset": offset,
            "bytes_read": len(used),
            "next_offset": next_offset,
            "total_bytes": total,
            "eof": next_offset >= total,
            "content": decoded,
        }

    def delete_file(self, *, file_id):
        if FILE_ID_RE.fullmatch(file_id) is None:
            raise ValueError("invalid_file_id")
        self._ensure_identity()
        return self._request_json(f"/v2/files/{file_id}", method="DELETE")


def _format_error(exc):
    if isinstance(exc, APIError):
        code = exc.code if exc.bridge_response or exc.status is None else f"http_{exc.status}"
        payload = {"error": code}
        if exc.status is not None:
            payload["status"] = exc.status
        if code in ERROR_MESSAGES:
            payload["message"] = ERROR_MESSAGES[code]
        return payload
    if isinstance(exc, Rejected):
        payload = {"error": exc.code, "status": exc.status}
        if exc.code in ERROR_MESSAGES:
            payload["message"] = ERROR_MESSAGES[exc.code]
        return payload
    code = str(exc) if isinstance(exc, ValueError) and str(exc) else type(exc).__name__
    payload = {"error": code}
    if code in ERROR_MESSAGES:
        payload["message"] = ERROR_MESSAGES[code]
    return payload


def _validate_tool_arguments(schema, arguments):
    if not isinstance(arguments, dict):
        raise McpError("invalid_tool_arguments")
    required = set(schema.get("required", ()))
    props = schema.get("properties", {})
    if not required <= arguments.keys() <= props.keys():
        raise McpError("invalid_tool_arguments")
    for key, value in arguments.items():
        spec = props[key]
        expected_type = spec["type"]
        if expected_type == "string":
            if not isinstance(value, str):
                raise McpError(f"invalid_{key}")
            if "minLength" in spec and len(value) < spec["minLength"]:
                raise McpError(f"invalid_{key}")
            if "maxLength" in spec and len(value) > spec["maxLength"]:
                raise McpError(f"invalid_{key}")
            if "enum" in spec and value not in spec["enum"]:
                raise McpError(f"invalid_{key}")
            if "pattern" in spec and re.fullmatch(spec["pattern"], value) is None:
                raise McpError(f"invalid_{key}")
        elif expected_type == "integer":
            if not _is_int(value):
                raise McpError(f"invalid_{key}")
            if "minimum" in spec and value < spec["minimum"]:
                raise McpError(f"invalid_{key}")
            if "maximum" in spec and value > spec["maximum"]:
                raise McpError(f"invalid_{key}")
        elif expected_type == "number":
            if not _is_number(value):
                raise McpError(f"invalid_{key}")
            if "minimum" in spec and value < spec["minimum"]:
                raise McpError(f"invalid_{key}")
            if "maximum" in spec and value > spec["maximum"]:
                raise McpError(f"invalid_{key}")
        elif expected_type == "boolean":
            if type(value) is not bool:
                raise McpError(f"invalid_{key}")
        elif expected_type == "array":
            if not isinstance(value, list):
                raise McpError(f"invalid_{key}")
            if "maxItems" in spec and len(value) > spec["maxItems"]:
                raise McpError(f"invalid_{key}")
            item_spec = spec["items"]
            for item in value:
                if not isinstance(item, str):
                    raise McpError(f"invalid_{key}")
                if "minLength" in item_spec and len(item) < item_spec["minLength"]:
                    raise McpError(f"invalid_{key}")
                if "pattern" in item_spec and re.fullmatch(item_spec["pattern"], item) is None:
                    raise McpError(f"invalid_{key}")


class StdioMcpServer:
    def __init__(self, client):
        self.client = client
        self.protocol_version = None

    def _call_tool(self, params):
        name = params.get("name")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(name, str) or name not in TOOLS_BY_NAME:
            raise McpError("unknown_tool")
        schema = TOOLS_BY_NAME[name]["inputSchema"]
        _validate_tool_arguments(schema, arguments)

        try:
            if name == "get_status":
                result = self.client.get_status()
            elif name == "send_request":
                result = self.client.send_request(**arguments)
            elif name == "get_result":
                result = self.client.get_result(**arguments)
            elif name == "list_requests":
                result = self.client.list_requests(**arguments)
            elif name == "list_files":
                result = self.client.list_files(**arguments)
            elif name == "upload_file":
                result = self.client.upload_file(**arguments)
            elif name == "download_file":
                result = self.client.download_file(**arguments)
            elif name == "read_file":
                result = self.client.read_file(**arguments)
                if isinstance(result, dict) and result.get("_mcp_image"):
                    meta = result["meta"]
                    return {
                        "content": [
                            {
                                "type": "image",
                                "data": result["data_base64"],
                                "mimeType": result["mime_type"],
                            },
                            {"type": "text", "text": json.dumps(meta, ensure_ascii=False, allow_nan=False)},
                        ],
                        "structuredContent": meta,
                        "isError": False,
                    }
            else:
                result = self.client.delete_file(**arguments)
            return _tool_output(result)
        except (APIError, Rejected, ValueError, OSError, HTTPException) as exc:
            payload = _format_error(exc)
            if isinstance(exc, APIError) and hasattr(exc, "request_id"):
                payload["request_id"] = exc.request_id
                payload["intake"] = exc.intake
            return _tool_output(payload, error=True)

    def _result_for(self, method, params):
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = (
                requested
                if requested in SUPPORTED_PROTOCOL_VERSIONS
                else SUPPORTED_PROTOCOL_VERSIONS[-1]
            )
            self.protocol_version = version
            return {
                "protocolVersion": version,
                "capabilities": CAPABILITIES,
                "serverInfo": SERVER_INFO,
                "instructions": INSTRUCTIONS,
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": list(TOOLS)}
        if method == "tools/call":
            return self._call_tool(params)
        raise McpError("method_not_found", -32601)

    def rpc(self, request):
        if (
            not isinstance(request, dict)
            or request.get("jsonrpc") != "2.0"
            or not isinstance(request.get("method"), str)
            or ("id" in request and type(request["id"]) not in (int, str))
        ):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid_request"}}
        if "id" not in request:
            return None
        response = {"jsonrpc": "2.0", "id": request["id"]}
        try:
            params = request.get("params", {})
            if params is None:
                params = {}
            if not isinstance(params, dict):
                raise McpError("invalid_params")
            response["result"] = self._result_for(request["method"], params)
        except McpError as exc:
            response["error"] = {"code": exc.code, "message": str(exc)}
        except Exception as exc:
            LOG.warning("mcp_rpc_internal_error method=%s error=%s", request.get("method"), type(exc).__name__)
            response["error"] = {"code": -32603, "message": "internal_error"}
        return response

    def handle_message(self, payload):
        if isinstance(payload, list):
            if self.protocol_version in ("2025-06-18", "2025-11-25"):
                return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid_request"}}
            if not payload or len(payload) > MAX_BATCH:
                return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid_request"}}
            results = [item for req in payload if (item := self.rpc(req)) is not None]
            return results or None
        return self.rpc(payload)

    def run(self, stdin=None, stdout=None):
        in_stream = sys.stdin.buffer if stdin is None else stdin
        out_stream = sys.stdout.buffer if stdout is None else stdout

        def emit_frame(data):
            raw = (json.dumps(data, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
            out_stream.write(raw)
            out_stream.flush()

        while True:
            raw_line = in_stream.readline(MAX_STDIN_LINE + 1)
            if not raw_line:
                return 0
            if len(raw_line) > MAX_STDIN_LINE:
                if not raw_line.endswith(b"\n"):
                    while True:
                        chunk = in_stream.readline(65536)
                        if not chunk or chunk.endswith(b"\n"):
                            break
                emit_frame({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid_request"}})
                continue
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                decoded = stripped.decode("utf-8")
                payload = json.loads(decoded, parse_constant=_reject_json_constant)
            except (UnicodeDecodeError, ValueError, RecursionError):
                emit_frame({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse_error"}})
                continue
            response = self.handle_message(payload)
            if response is not None:
                emit_frame(response)


def main(argv=None):
    os.umask(0o077)
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Botbridge local stdio MCP server for coding agents.")
    parser.add_argument("--config", type=Path, help="Path to 0600 peer config JSON (or set BOTBRIDGE_CONFIG)")
    args = parser.parse_args(argv)
    raw_path = args.config or (Path(env_val) if (env_val := os.environ.get("BOTBRIDGE_CONFIG")) else None)
    if raw_path is None:
        parser.error("--config or BOTBRIDGE_CONFIG is required")
    try:
        cfg = load_peer_config(raw_path.expanduser())
    except (OSError, ValueError) as exc:
        code = str(exc) if isinstance(exc, ValueError) and str(exc) else type(exc).__name__
        detail = ERROR_MESSAGES.get(code, code)
        print(f"botbridge mcp_server config error: {detail}", file=sys.stderr)
        return 1
    client = BridgeClient(cfg["base"], cfg["token"], expected_peer=cfg.get("peer"))
    return StdioMcpServer(client).run()


if __name__ == "__main__":
    sys.exit(main())
