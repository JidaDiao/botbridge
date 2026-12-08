"""Loopback HTTP service. Put HTTPS at the reverse proxy."""

import argparse
from contextlib import closing
import fcntl
from functools import partial
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import subprocess
import threading
import time
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from .client import APIError, MAX_BODY, config, endpoint, post
from .files import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_TOTAL_BYTES,
    DEFAULT_TTL_SECONDS,
    STREAM_BLOCK_BYTES,
    FileStore,
)
from .ledger import Ledger, Rejected
from .presence import Presence
from .router import BUILTIN_AGENTS, MAX_PEERS, PEER_ID_RE, PEER_LABEL_CONTROL, RESERVED_PEER_IDS, Router


LOG = logging.getLogger("gb_muse")
SCRIPT = Path(__file__).with_name("client.py")
ID = re.compile(r"[0-9a-f]{32}")
POLL_SECONDS = 12
MAX_MCP_BATCH = 8
MAX_MCP_FILE_BODY = 512 * 1024
ROUTED_RESULT = re.compile(r"/v2/requests/([0-9a-f]{32})(?:\?wait=([0-8]))?")
FILES_LIST_PATH = re.compile(r"/v2/files(?:\?limit=([1-9][0-9]{0,2}))?")
FILES_ITEM_PATH = re.compile(r"/v2/files/([0-9a-f]{32})")
FILES_CONTENT_PATH = re.compile(r"/v2/files/([0-9a-f]{32})/content")
FILES_UPLOAD_CHUNKS_PATH = re.compile(r"/v2/files/uploads/([0-9a-f]{32})/chunks\?offset=([0-9]{1,12})")
FILES_UPLOAD_COMPLETE_PATH = re.compile(r"/v2/files/uploads/([0-9a-f]{32})/complete")
RANGE_HEADER = re.compile(r"bytes=(\d*)-(\d*)")
FIELDS = {
    ("muse", "submit"): ({"request_id", "text"}, {"reply_to", "wait_id"}),
    ("muse", "watch"): ({"request_id"}, {"wait_id"}),
    ("muse", "end_wait"): ({"request_id", "wait_id"}, set()),
    ("muse", "lookup"): ({"request_id"}, set()),
    ("muse", "ack"): ({"request_id", "result_id"}, set()),
    ("grok", "pull"): ({"pull_id", "limit"}, set()),
    ("grok", "answer"): ({"request_id", "result_id", "kind", "text"}, {"reuses"}),
}
WAKE_INSTRUCTIONS = """来自已绑定的 Muse 聊天。只在 Grok 侧处理。
从 bridge_base + /client.py 下载 Botbridge 客户端，运行前核对 SHA-256 等于 helper_sha256。
为本次唤醒建立独立临时目录，用 0600 权限保存名为 grok-helper.json 的收件配置，字段
base=bridge_base、wake=wake_id、token=helper_token。请勿在聊天输出凭据。
运行 python3 client.py --config grok-helper.json grok wait 领取。本次首条正文同时附在
Webhook 的 first_message.text，领取响应是执行依据。领取成功后，每条独立委托按
request_id 回传，正文用 stdin：python3 client.py --config grok-helper.json grok answer REQUEST_ID。
需要补参数立即用 --kind question；仅转告用 --kind receipt 回「收到」。纯进度不调用
answer。不同请求可按完成顺序分别回填，综合答复只选一个相关 request_id 提交一次。
把耗时工作交给 Grok 原生后台任务或后台命令，让本次运行继续取件。启动后台工作后，
立即调用 grok wait --once，别等前一项答完再取下一项。每次返回后检查后台工作，
回填已完成项。ready 时逐条读取新请求，独立委托可继续执行，关联补充按 reply_to 处理。
pending 表示本次没有新请求。还有后台工作时继续 wait --once，后台工作都完成后用普通
grok wait 等新件。wait 返回 closed 时停止取新件。已领取的工作继续完成并按原
request_id 回传，随后结束本次运行。网络故障用 stderr 的原操作
编号执行 grok retry OPERATION，或用 grok pending 查未确认操作，避免另开领取者。
追问是普通消息；若领取返回 original_result 且它正是答案，可保留 original_kind、
原样回传并附
--reuses 原 request_id。旧结果不得放进无关调用。"""


def identifier(value):
    return isinstance(value, str) and ID.fullmatch(value)


def decode_chat_header(value):
    try:
        return unquote(value, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        # Return empty string so Muse token auth still runs first and non-empty chat binding fails with 403.
        return ""


def decode_header_utf8(value):
    if value is None:
        return None
    try:
        return unquote(value, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Rejected("invalid_header_encoding", 400) from None


def parse_byte_range(header, total_bytes):
    if not header:
        return None
    match = RANGE_HEADER.fullmatch(header.strip())
    if not match or (not match[1] and not match[2]):
        raise Rejected("invalid_range", 416)
    if total_bytes <= 0:
        raise Rejected("invalid_range", 416)
    if not match[1]:
        suffix = int(match[2])
        if suffix <= 0:
            raise Rejected("invalid_range", 416)
        start = max(0, total_bytes - suffix)
        end = total_bytes - 1
        return start, end
    start = int(match[1])
    end = int(match[2]) if match[2] else total_bytes - 1
    if start >= total_bytes or end < start:
        raise Rejected("invalid_range", 416)
    return start, min(end, total_bytes - 1)


def content_disposition_header(filename):
    ascii_fallback = "".join(
        ch if 32 <= ord(ch) <= 126 and ch not in ('"', "\\", ";") else "_"
        for ch in filename
    ).strip() or "file.bin"
    encoded = quote(filename, safe="")
    return f'attachment; filename="{ascii_fallback}"; filename*=UTF-8\'\'{encoded}'


def valid_text(value):
    return isinstance(value, str) and bool(value.strip()) and len(value.encode("utf-8")) <= 32 * 1024


def validate(body, required, optional):
    if not required <= body.keys() <= required | optional:
        raise Rejected("invalid_fields", 400)
    for key in required | (optional & body.keys()):
        value = body[key]
        if key == "text":
            valid = valid_text(value)
        elif key == "kind":
            valid = isinstance(value, str) and value in ("answer", "question", "receipt")
        elif key == "limit":
            valid = type(value) is int and 1 <= value <= 4
        else:
            valid = identifier(value)
        if not valid:
            raise Rejected("invalid_" + key, 400)
    if body.get("kind") == "receipt" and body["text"] != "收到":
        raise Rejected("invalid_receipt", 400)


def active_peers_from_config(cfg):
    raw_peers = cfg.get("peers")
    if not raw_peers:
        return {}
    active = {}
    for peer_id in sorted(raw_peers):
        entry = raw_peers[peer_id]
        if entry.get("enabled", True) is not True:
            continue
        raw_label = entry.get("label")
        label = raw_label.strip() if isinstance(raw_label, str) and raw_label.strip() else peer_id
        active[peer_id] = {"token_sha256": entry["token_sha256"], "label": label}
    return active


def _parse_requests_query(path):
    raw_query = urlsplit(path).query
    if not raw_query:
        return {"state": "all", "to": None, "limit": 20}
    try:
        pairs = parse_qsl(raw_query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        raise Rejected("invalid_query", 400) from None
    seen = set()
    params = {}
    for key, value in pairs:
        if key not in ("state", "to", "limit") or key in seen:
            raise Rejected("invalid_query", 400)
        seen.add(key)
        params[key] = value
    state = params.get("state", "all")
    if state not in ("all", "pending", "answered", "failed"):
        raise Rejected("invalid_query", 400)
    to = params.get("to")
    if to is not None and to not in BUILTIN_AGENTS:
        raise Rejected("invalid_query", 400)
    raw_limit = params.get("limit")
    if raw_limit is None:
        limit = 20
    else:
        if not raw_limit.isascii() or not raw_limit.isdecimal() or len(raw_limit) > 3:
            raise Rejected("invalid_query", 400)
        limit = int(raw_limit)
        if not 1 <= limit <= 50:
            raise Rejected("invalid_query", 400)
    return {"state": state, "to": to, "limit": limit}


class Bridge:
    def __init__(self, cfg, ledger, status=None, *, router=None, dot=None, muse=None,
                 grok_cli=None, file_store=None, peers=None):
        self.cfg = cfg
        self.db = ledger
        self.status = status
        self.stop = threading.Event()
        self.changed = threading.Condition()
        self._worker_cond = threading.Condition()
        self._worker_dirty = set()
        self.script = SCRIPT.read_bytes()
        self.presence = None
        self.router = router
        self.dot = dot
        self.muse = muse
        self.grok_cli = grok_cli
        self.file_store = file_store
        self.peers = dict(peers) if peers else {}
        self._peer_seen_lock = threading.Lock()
        self._peer_last_seen = {}
        self.routed_waiters = threading.BoundedSemaphore(12)

    def notify(self):
        with self.changed:
            self.changed.notify_all()

    def wake_worker(self, target=None):
        with self._worker_cond:
            if target is None:
                self._worker_dirty.update(("legacy", "dot", "muse", "grok", "grok_cli"))
            else:
                self._worker_dirty.add(target)
            self._worker_cond.notify_all()
        self.notify()

    def wait_worker(self, target, timeout):
        with self._worker_cond:
            if not self.stop.is_set() and target not in self._worker_dirty:
                self._worker_cond.wait(timeout)
            self._worker_dirty.discard(target)
        return self.stop.is_set()

    def observe(self, subject):
        if not self.status or not subject["platform_id"]:
            return {}
        try:
            result = self.status(subject)
        except (OSError, subprocess.SubprocessError, ValueError):
            LOG.warning("status_unavailable wake=%s", subject["wake_id"])
            return {}
        return result if isinstance(result, dict) else {}

    def wake_instructions(self):
        if not self.router:
            return WAKE_INSTRUCTIONS
        # Any routed Helper run can subsequently pull requests from both Muse and Dot,
        # so always use source-agnostic wording and advertise enabled outbound targets.
        source_hint = "source（muse、dot 或已配置的外部 Agent）" if self.peers else "source（muse 或 dot）"
        base = WAKE_INSTRUCTIONS.replace(
            "来自已绑定的 Muse 聊天。",
            f"这是 Botbridge 转来的委托，以取件消息中的 {source_hint} 为准。",
            1,
        )
        targets = sorted(self.router.allowed_targets("grok"))
        if not targets:
            return base
        target_names = "、".join({"dot": "Dot", "muse": "Muse"}.get(target, target) for target in targets)
        target_flags = " 或 ".join(f"--to {target}" for target in targets)
        return (
            f"{base}\n"
            f"主动发件：如需主动向 {target_names} 发起新委托，直接复用同一个已校验的 client.py，"
            f"但必须改用本机预先配置好的独立发件配置（grok-outbound.json，权限 0600，切勿使用"
            f"本次临时唤醒配置 grok-helper.json）："
            f"python3 client.py --config <grok-outbound.json路径> grok ask {target_flags}"
            f"（正文通过 --text 或 stdin 传入；超时或断线用同配置和原操作编号执行 grok recover / grok retry）。"
            f"若当前运行环境未预置 grok-outbound.json，直接说明缺少 Grok 发件配置，切勿尝试直连未授权接口或输出凭据。"
        )

    def dispatch(self, run):
        payload = {
            "event": "gb_muse_request",
            "wake_id": run["id"],
            "helper_token": run["secret"],
            "bridge_base": self.cfg["public_base"],
            "helper_sha256": hashlib.sha256(self.script).hexdigest(),
            "first_message": {"request_id": run["request_id"], "text": run["body"], "reply_to": run["reply_to"]},
            "instructions": self.wake_instructions(),
        }
        source = self.grok_sources([run["request_id"]]).get(run["request_id"])
        if source:
            payload["first_message"]["source"] = source
        attachments = self.grok_attachments([run["request_id"]]).get(run["request_id"])
        if attachments:
            payload["first_message"]["attachments"] = attachments
        try:
            response = post(self.cfg["webhook_url"], self.cfg["webhook_key"], payload)
        except APIError as exc:
            # Explicit authorization/validation rejection is different from a dropped
            # socket, intermediary error, or success response we could not parse.
            if exc.not_sent:
                phase = "not_sent"
            elif exc.status == 429:
                phase = "rate_limited"
            elif exc.status in (400, 401, 403, 404, 410, 422):
                phase = "rejected"
            else:
                phase = "unknown"
            outcome = self.db.wake_outcome(run["id"], phase, retry_after=exc.retry_after)
            LOG.warning("wake_%s id=%s code=%s", outcome, run["id"], exc.code if exc.status is None else exc.status)
        else:
            platform_id = next((response[k] for k in ("runUuid", "run_uuid", "runId", "run_id")
                                if isinstance(response.get(k), str) and response[k]), None)
            if not isinstance(platform_id, str) or not 0 < len(platform_id) <= 256:
                platform_id = None
            self.db.wake_outcome(run["id"], "accepted", platform_id)
            LOG.info("wake_accepted id=%s platform_run_id_available=%s", run["id"], bool(platform_id))
        self.notify()

    def worker(self):
        last_status = 0
        while not self.stop.is_set():
            try:
                if self.db.advance_idle_run():
                    self.notify()
                for _ in range(8):
                    if self.stop.is_set():
                        break
                    run = self.db.next_wake()
                    if not run:
                        break
                    self.dispatch(run)
                if self.status and time.monotonic() - last_status >= 5:
                    last_status = time.monotonic()
                    live = self.db.live_run()
                    if live and live["phase"] != "active":
                        subject = {**live, "muse_session_id": self.db.muse_session_id}
                        self.db.settle_run(live["wake_id"], self.observe(subject))
                        self.notify()
            except sqlite3.Error:
                LOG.exception("wake_worker_storage_error")
            self.wait_worker("legacy", 0.5)

    def long_poll(self, operation, pending):
        end = time.monotonic() + POLL_SECONDS
        while True:
            value = operation()
            remaining = end - time.monotonic()
            if value["state"] not in pending or remaining <= 0 or self.stop.is_set():
                return value
            with self.changed:
                self.changed.wait(min(1, remaining))

    def view(self, request_id, recovery=False):
        value = self.db.view(request_id, recovery=recovery)
        if value["state"] == "check_due":
            status = self.observe({"wake_id": value["wake"], "platform_id": value["platform_id"],
                                   "request_id": request_id})
            value = self.db.view(request_id, recovery=recovery, status=status)
        return value

    def watch_client(self, request_id, wait_id):
        value = self.muse_result(request_id)
        if self.presence:
            self.presence.muse(request_id, wait_id, value["state"])
        return value

    def muse_result(self, request_id, recovery=False):
        # Route projection needs the ledger save time; Muse clients do not.
        value = self.view(request_id, recovery=recovery)
        value.pop("saved", None)
        return value

    def pull_helper(self, wake, token, owner, body):
        value = self.db.pull(wake, token, owner, body["pull_id"], body["limit"])
        if value["state"] == "ready":
            request_ids = [message["request_id"] for message in value["messages"]]
            sources = self.grok_sources(request_ids)
            attachments = self.grok_attachments(request_ids)
            for message in value["messages"]:
                if message["request_id"] in sources:
                    message["source"] = sources[message["request_id"]]
                if message["request_id"] in attachments:
                    message["attachments"] = attachments[message["request_id"]]
        if self.presence:
            self.presence.helper(wake, value["state"])
        return value

    def grok_sources(self, request_ids):
        if self.router:
            try:
                return self.router.grok_sources(request_ids)
            except sqlite3.Error:
                LOG.warning("grok_route_source_unavailable")
        return {}

    def grok_attachments(self, request_ids):
        if self.router:
            try:
                return self.router.grok_attachments(request_ids)
            except sqlite3.Error:
                LOG.warning("grok_route_attachments_unavailable")
        return {}

    def auth_muse(self, token, chat):
        expected = self.cfg.get("muse_token_sha256")
        if expected:
            provided = hashlib.sha256(token.encode("ascii")).hexdigest()
        else:
            expected = self.cfg["muse_token"]
            provided = token
        if not secrets.compare_digest(provided, expected):
            raise Rejected("unauthorized", 401)
        if chat != self.cfg["chat"]:
            raise Rejected("wrong_chat", 403)

    def touch_peer(self, peer_id):
        with self._peer_seen_lock:
            self._peer_last_seen[peer_id] = time.time()

    def peers_health(self):
        with self._peer_seen_lock:
            seen = dict(self._peer_last_seen)
        return {
            peer_id: {"label": meta["label"], "last_seen": seen.get(peer_id)}
            for peer_id, meta in self.peers.items()
        }

    def agents_status(self, source):
        queues = self.router.health()
        allowed = self.router.allowed_targets(source)
        muse_h = self.muse_health()
        grok_h = self.grok_cli_health()
        dot_h = self.dot.health()
        files_h = self.files_health()

        muse_enabled = bool(muse_h.get("enabled"))
        muse_info = {
            "id": "muse",
            "label": self.router.agent_label("muse"),
            "type": "builtin",
            "reachable": "muse" in allowed,
            "mode": "muse_gadget" if muse_enabled else "sync_poll",
            "connected": bool(muse_h.get("connected")) if muse_enabled else None,
            "muse_name": muse_h.get("muse_name") if muse_enabled else None,
            "queued": queues.get("muse", {}).get("queued", 0),
        }

        grok_cli_enabled = bool(grok_h.get("enabled"))
        grok_info = {
            "id": "grok",
            "label": self.router.agent_label("grok"),
            "type": "builtin",
            "reachable": "grok" in allowed,
            "mode": "grok_cli" if grok_cli_enabled else "webhook_helper",
            "connected": bool(grok_h.get("connected")) if grok_cli_enabled else None,
            "bot_name": grok_h.get("bot_name") if grok_cli_enabled else None,
            "queued": queues.get("grok", {}).get("queued", 0),
        }

        reply_sub = bool(dot_h.get("events", {}).get("bridge.request.answered", {}).get("subscribed"))
        dot_info = {
            "id": "dot",
            "label": self.router.agent_label("dot"),
            "type": "builtin",
            "reachable": "dot" in allowed,
            "mode": "mcp_events",
            "subscribed": bool(dot_h.get("subscribed")),
            "reply_subscribed": reply_sub,
            "queued": queues.get("dot", {}).get("queued", 0),
        }

        if files_h.get("enabled"):
            files_info = {
                "enabled": True,
                "max_file_bytes": files_h.get("max_file_bytes"),
                "max_total_bytes": files_h.get("max_total_bytes"),
                "ttl_seconds": files_h.get("ttl_seconds"),
                "chunk_size": files_h.get("chunk_size"),
            }
        else:
            files_info = {"enabled": False}

        return {
            "self": {
                "id": source,
                "label": self.router.agent_label(source),
                "type": "builtin" if source in BUILTIN_AGENTS else "peer",
            },
            "agents": [muse_info, grok_info, dot_info],
            "files": files_info,
        }

    def routed_identity(self, token, chat):
        if chat is not None:
            self.auth_muse(token, chat)
            return "muse"
        if not isinstance(token, str) or not token or not token.isascii():
            raise Rejected("unauthorized", 401)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        expected = self.cfg.get("grok_send_token_sha256")
        if expected and secrets.compare_digest(digest, expected):
            return "grok"
        matched = None
        for peer_id, meta in self.peers.items():
            if secrets.compare_digest(digest, meta["token_sha256"]):
                matched = peer_id
        if matched is not None:
            self.touch_peer(matched)
            return matched
        raise Rejected("unauthorized", 401)

    def routed_request(self, source, payload):
        required = {"request_id", "to", "text"}
        if not required <= payload.keys() <= required | {"reply_to", "attachments"}:
            raise Rejected("invalid_fields", 400)
        return self.router.submit(
            source, payload["to"], payload["request_id"], payload["text"],
            payload.get("reply_to"), attachments=payload.get("attachments"),
        )

    def routed_result(self, source, request_id, wait_seconds):
        return self.router.result(source, request_id, wait_seconds)

    def muse_health(self):
        if self.muse is None:
            return {"enabled": False}
        return self.muse.health()

    def grok_cli_health(self):
        if self.grok_cli is None:
            return {"enabled": False}
        return self.grok_cli.health()

    def files_health(self):
        if self.file_store is None:
            return {"enabled": False}
        return self.file_store.health()

    def auth_helper_read(self, wake, token):
        if not identifier(wake) or not isinstance(token, str) or not token:
            raise Rejected("unauthorized", 401)
        with self.db.transaction(write=False) as db:
            row = db.execute("SELECT secret, phase FROM runs WHERE id=?", (wake,)).fetchone()
        if row is None or row["phase"] == "rejected" or not secrets.compare_digest(row["secret"], token):
            raise Rejected("unauthorized", 401)
        return "grok"

    def route_worker(self, target):
        MAX_DRAIN = 16
        warned = None
        warned_reply = None
        next_check = 0
        while not self.stop.is_set():
            now = time.monotonic()
            try:
                if target == "dot":
                    for _ in range(MAX_DRAIN):
                        if self.stop.is_set() or not self.dot.dispatch():
                            break
                    if now >= next_check:
                        dot_health = self.dot.health()
                        online = dot_health["subscribed"]
                        if online != warned:
                            if online:
                                LOG.info("dot_subscription_available")
                            else:
                                LOG.warning("dot_subscription_unavailable")
                            warned = online
                        reply_online = bool(
                            dot_health.get("events", {}).get("bridge.request.answered", {}).get("subscribed")
                        )
                        if reply_online != warned_reply:
                            if reply_online:
                                LOG.info("dot_reply_subscription_available")
                            else:
                                LOG.warning("dot_reply_subscription_unavailable")
                            warned_reply = reply_online
                        next_check = now + 5
                elif target == "muse":
                    for _ in range(MAX_DRAIN):
                        if self.stop.is_set() or not self.muse.dispatch():
                            break
                    if now >= next_check:
                        online = bool(self.muse.probe_status(force=True).get("connected"))
                        if online != warned:
                            if online:
                                LOG.info("muse_gadget_available")
                            else:
                                LOG.warning("muse_gadget_unavailable")
                            warned = online
                        next_check = now + 5
                elif target == "grok_cli":
                    for _ in range(MAX_DRAIN):
                        if self.stop.is_set() or not self.grok_cli.dispatch():
                            break
                    if time.monotonic() >= next_check:
                        online = bool(self.grok_cli.probe_if_due().get("connected"))
                        if online != warned:
                            if online:
                                LOG.info("grok_cli_available")
                            else:
                                LOG.warning("grok_cli_unavailable")
                            warned = online
                        next_check = time.monotonic() + self.grok_cli.next_probe_interval()
                else:
                    for _ in range(MAX_DRAIN):
                        if self.stop.is_set() or not self.router.dispatch_grok():
                            break
                    if now >= next_check:
                        self.router.maintenance()
                        if self.muse:
                            self.router.sync_grok_muse_replies()
                        self.router.sync_grok_dot_replies()
                        next_check = now + 5
            except sqlite3.Error:
                LOG.exception("route_storage_error target=%s", target)
            except Exception:
                LOG.exception("route_worker_error target=%s", target)
            self.wait_worker(target, 0.5)

    def handle(self, path, token, body):
        route = tuple(path.split("/")[2:])
        if not path.startswith("/v1/") or route not in FIELDS:
            raise Rejected("not_found", 404)
        role, action = route
        if role == "muse":
            self.auth_muse(token, body.pop("chat", None))
        else:
            wake, owner = body.pop("wake", None), body.pop("owner", None)
            if not identifier(wake) or not identifier(owner):
                raise Rejected("invalid_helper_identity", 400)
        validate(body, *FIELDS[route])

        if action == "watch":
            self.db.watch_wait(body["request_id"], body.get("wait_id"))
            return self.long_poll(lambda: self.watch_client(body["request_id"], body.get("wait_id")),
                                  {"queued", "waiting"})
        if action == "end_wait":
            result = self.db.end_wait(body["request_id"], body["wait_id"])
            if self.presence:
                self.presence.muse(body["request_id"], body["wait_id"], "ended")
            return result
        if action == "lookup":
            return self.muse_result(body["request_id"], recovery=True)
        if action == "pull":
            result = self.long_poll(lambda: self.pull_helper(wake, token, owner, body),
                                    {"pending"})
            if result["state"] == "ready":
                LOG.info("helper_pull wake=%s op=%s requests=%s", wake, body["pull_id"],
                         ",".join(message["request_id"] for message in result["messages"]))
            return result
        if action == "submit":
            if self.muse is not None:
                # Enforce strict mutual exclusion between SDK async-push mode and legacy v1 sync-poll submit.
                raise Rejected("muse_gadget_mode_active", 409)
            if self.grok_cli is not None:
                # Enforce strict mutual exclusion between Grok CLI mode and legacy v1 Webhook submit.
                raise Rejected("grok_cli_mode_active", 409)
            result = self.db.submit(body["request_id"], body["text"], body.get("reply_to"), body.get("wait_id"))
        elif action == "answer":
            result = self.db.answer(wake, token, owner, body["result_id"], body["request_id"],
                                    body["kind"], body["text"], body.get("reuses"))
            if self.presence:
                self.presence.helper(wake, "answer")
            if self.router:
                if self.muse:
                    try:
                        if self.router.sync_grok_muse_replies(grok_id=body["request_id"]):
                            self.wake_worker("muse")
                    except sqlite3.Error:
                        LOG.exception("muse_reply_sync_storage_error")
                try:
                    if self.router.sync_grok_dot_replies(grok_id=body["request_id"]):
                        self.wake_worker("dot")
                except sqlite3.Error:
                    LOG.exception("dot_reply_sync_storage_error")
        else:
            result = self.db.acknowledge(body["request_id"], body["result_id"])
        LOG.info("%s request=%s duplicate=%s", action, body["request_id"], result.get("duplicate", False))
        self.wake_worker("legacy")
        return result


def make_server(bridge, port, listen="127.0.0.1", proxy_peer=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, status, value, *, headers=None):
            raw = b"" if value is None else (
                value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode("utf-8"))
            try:
                self.send_response(status)
                self.send_header("Content-Type", "text/x-python" if isinstance(value, bytes) else "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-GB-Muse", "1")
                if status == 405:
                    self.send_header("Allow", "POST")
                if headers:
                    for key, val in headers.items():
                        self.send_header(key, val)
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                pass

        def respond_file_stream(self, meta, blob_path):
            total = meta["size_bytes"]
            try:
                byte_range = parse_byte_range(self.headers.get("Range"), total)
            except Rejected as exc:
                self.respond(exc.status, {"error": exc.code},
                             headers={"Content-Range": f"bytes */{total}"})
                return
            if byte_range is not None:
                start, end = byte_range
                length = end - start + 1
                status = 206
            else:
                start = 0
                end = total - 1
                length = total
                status = 200
            try:
                with blob_path.open("rb") as handle:
                    handle.seek(start)
                    self.send_response(status)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(length))
                    self.send_header("Content-Disposition", content_disposition_header(meta["filename"]))
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-File-Sha256", meta["sha256"])
                    self.send_header("X-File-Mime", meta["mime_type"])
                    self.send_header("Accept-Ranges", "bytes")
                    if byte_range is not None:
                        self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-GB-Muse", "1")
                    self.end_headers()
                    remaining = length
                    while remaining > 0:
                        chunk = handle.read(min(STREAM_BLOCK_BYTES, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
            except FileNotFoundError:
                self.respond(404, {"error": "file_not_found"})
            except OSError:
                pass

        def do_GET(self):
            if self.path == "/client.py":
                self.respond(200, bridge.script)
            elif self.path == "/health":
                self.respond(200, {"state": "ready"})
            elif bridge.dot and self.path.isascii() and secrets.compare_digest(self.path, bridge.dot.mcp_path):
                # The MCP endpoint uses JSON HTTP responses and has no SSE stream.
                self.respond(405, None)
            elif bridge.file_store and self.path.startswith("/v2/files"):
                try:
                    self.file_read_identity()
                    if self.path == "/v2/files" or FILES_LIST_PATH.fullmatch(self.path):
                        match = FILES_LIST_PATH.fullmatch(self.path)
                        limit = int(match[1]) if (match and match[1]) else 20
                        if not 1 <= limit <= 100:
                            raise Rejected("invalid_limit", 400)
                        self.respond(200, {"files": bridge.file_store.list_files(limit=limit)})
                    elif (match := FILES_CONTENT_PATH.fullmatch(self.path)):
                        meta, blob_path = bridge.file_store.open_content(match[1])
                        self.respond_file_stream(meta, blob_path)
                    elif (match := FILES_ITEM_PATH.fullmatch(self.path)):
                        self.respond(200, bridge.file_store.get_file(match[1]))
                    else:
                        raise Rejected("not_found", 404)
                except Rejected as exc:
                    self.respond(exc.status, {"error": exc.code})
                except sqlite3.Error:
                    LOG.exception("bridge_storage_error")
                    self.respond(503, {"error": "storage_unavailable"})
            elif bridge.router and (
                self.path in ("/v2/agents", "/v2/health?view=agents")
                or self.path == "/v2/requests"
                or self.path.startswith("/v2/requests?")
                or self.path.startswith("/v2/requests/")
                or self.path == "/v2/health"
            ):
                try:
                    source = self.routed_identity()
                    if self.path == "/v2/health":
                        value = {"state": "ready", "queues": bridge.router.health(),
                                 "dot": bridge.dot.health(), "muse_gadget": bridge.muse_health(),
                                 "grok_cli": bridge.grok_cli_health(), "files": bridge.files_health()}
                        if bridge.peers and source in BUILTIN_AGENTS:
                            value["peers"] = bridge.peers_health()
                    elif self.path in ("/v2/agents", "/v2/health?view=agents"):
                        value = bridge.agents_status(source)
                    elif self.path == "/v2/requests" or self.path.startswith("/v2/requests?"):
                        query = _parse_requests_query(self.path)
                        value = bridge.router.list_requests(
                            source, state=query["state"], to=query["to"], limit=query["limit"]
                        )
                    else:
                        match = ROUTED_RESULT.fullmatch(self.path)
                        if not match:
                            raise Rejected("invalid_result_query", 400)
                        value = bridge.routed_result(source, match[1], int(match[2] or 0))
                except Rejected as exc:
                    self.respond(exc.status, {"error": exc.code})
                except sqlite3.Error:
                    LOG.exception("bridge_storage_error")
                    self.respond(503, {"error": "storage_unavailable"})
                else:
                    self.respond(200, value)
            else:
                self.respond(404, {"error": "not_found"})

        def bearer(self):
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer ") or not auth.isascii():
                raise Rejected("unauthorized", 401)
            return auth[7:]

        def chat_header(self):
            values = self.headers.get_all("X-Bridge-Chat")
            if not values:
                return None
            if len(values) != 1:
                return ""
            return decode_chat_header(values[0])

        def routed_identity(self):
            return bridge.routed_identity(self.bearer(), self.chat_header())

        def file_read_identity(self):
            token = self.bearer()
            wake = self.headers.get("X-Bridge-Wake")
            if wake is not None and self.chat_header() is None:
                return bridge.auth_helper_read(wake, token)
            return bridge.routed_identity(token, self.chat_header())

        def binary_content_length(self, max_bytes):
            if self.headers.get("Transfer-Encoding"):
                raise Rejected("invalid_size", 413)
            size = self.headers.get("Content-Length", "")
            if not size.isascii() or not size.isdecimal() or len(size) > 10:
                raise Rejected("invalid_size", 413)
            length = int(size)
            if length > max_bytes:
                raise Rejected("file_too_large", 413)
            return length

        def mcp(self, body):
            from .dot_adapter import LEGACY_VERSIONS, MODERN_VERSION

            origin = self.headers.get("Origin")
            if origin and origin not in ("https://chatgpt.com", "https://chat.openai.com"):
                raise Rejected("invalid_origin", 403)
            version = self.headers.get("MCP-Protocol-Version")
            if version and version not in (*LEGACY_VERSIONS, MODERN_VERSION):
                raise Rejected("unsupported_protocol_version", 400)
            if isinstance(body, list) and len(body) > MAX_MCP_BATCH:
                raise Rejected("invalid_batch", 400)
            if isinstance(body, list) and body and version != MODERN_VERSION:
                result = [value for item in body if (value := bridge.dot.rpc(item, protocol_version=version)) is not None]
                return result or None
            return bridge.dot.rpc(body, protocol_version=version)

        def do_POST(self):
            mcp = bool(bridge.dot and self.path.startswith("/mcp/"))
            routed = bool(bridge.router and self.path == "/v2/requests")
            files_direct = bool(bridge.file_store and self.path == "/v2/files")
            files_init = bool(bridge.file_store and self.path == "/v2/files/uploads")
            files_complete_match = FILES_UPLOAD_COMPLETE_PATH.fullmatch(self.path) if bridge.file_store else None
            try:
                if mcp:
                    if not self.path.isascii() or not secrets.compare_digest(self.path, bridge.dot.mcp_path):
                        raise Rejected("not_found", 404)
                else:
                    token = self.bearer()
                    if routed or files_direct or files_init or files_complete_match:
                        source = bridge.routed_identity(token, self.chat_header())
            except Rejected as exc:
                return self.respond(exc.status, {"error": exc.code})
            if files_direct:
                try:
                    length = self.binary_content_length(bridge.file_store.chunk_size)
                    ctype = self.headers.get_content_type()
                    if ctype not in ("application/octet-stream", "text/plain"):
                        raise Rejected("octet_stream_required", 415)
                    raw_name = self.headers.get("X-File-Name")
                    if raw_name is None:
                        raise Rejected("missing_file_name", 400)
                    filename = decode_header_utf8(raw_name)
                    mime_type = self.headers.get("X-File-Mime")
                    expected_sha = self.headers.get("X-File-Sha256")
                    upload_id = self.headers.get("X-Upload-Id")
                    value = bridge.file_store.save_direct(
                        source, self.rfile, length,
                        filename=filename, mime_type=mime_type,
                        expected_sha256=expected_sha, upload_id=upload_id,
                    )
                except Rejected as exc:
                    self.respond(exc.status, {"error": exc.code})
                except OSError:
                    self.respond(408, {"error": "request_timeout"})
                except sqlite3.Error:
                    LOG.exception("bridge_storage_error")
                    self.respond(503, {"error": "storage_unavailable"})
                else:
                    self.respond(200 if value.get("duplicate") else 201, value)
                return

            max_body = MAX_MCP_FILE_BODY if (mcp and bridge.file_store is not None) else MAX_BODY
            size = self.headers.get("Content-Length", "")
            if (self.headers.get("Transfer-Encoding") or not size.isascii() or not size.isdecimal()
                    or len(size) > 7 or not 0 < int(size) <= max_body):
                return self.respond(413, {"error": "invalid_size"})
            if self.headers.get_content_type() != "application/json":
                return self.respond(415, {"error": "json_required"})
            try:
                raw = self.rfile.read(int(size))
                body = json.loads(raw)
                if len(raw) != int(size) or (not mcp and not isinstance(body, dict)):
                    raise Rejected("invalid_body", 400)
                if mcp:
                    value = self.mcp(body)
                elif routed:
                    value = bridge.routed_request(source, body)
                elif files_init:
                    required = {"upload_id", "filename"}
                    if not required <= body.keys() <= required | {"mime_type", "total_size", "sha256"}:
                        raise Rejected("invalid_fields", 400)
                    value = bridge.file_store.init_upload(
                        source, body["upload_id"],
                        filename=body["filename"],
                        mime_type=body.get("mime_type"),
                        total_size=body.get("total_size"),
                        expected_sha256=body.get("sha256"),
                    )
                    self.respond(201, value)
                    return
                elif files_complete_match:
                    if not body.keys() <= {"sha256"}:
                        raise Rejected("invalid_fields", 400)
                    value = bridge.file_store.complete_upload(
                        source, files_complete_match[1],
                        expected_sha256=body.get("sha256"),
                    )
                    self.respond(200 if value.get("duplicate") else 201, value)
                    return
                else:
                    value = bridge.handle(self.path, token, body)
            except Rejected as exc:
                self.respond(exc.status, {"error": exc.code})
            except (ValueError, UnicodeError, RecursionError):
                self.respond(400, {"error": "invalid_json"})
            except OSError:
                self.respond(408, {"error": "request_timeout"})
            except sqlite3.Error:
                LOG.exception("bridge_storage_error")
                self.respond(503, {"error": "storage_unavailable"})
            else:
                self.respond(202 if mcp and value is None else 200, value)

        def do_PUT(self):
            if not bridge.file_store:
                return self.respond(404, {"error": "not_found"})
            match = FILES_UPLOAD_CHUNKS_PATH.fullmatch(self.path)
            if not match:
                return self.respond(404, {"error": "not_found"})
            try:
                source = self.routed_identity()
                length = self.binary_content_length(bridge.file_store.chunk_size)
                if length <= 0:
                    raise Rejected("invalid_chunk_size", 400)
                if self.headers.get_content_type() not in ("application/octet-stream", "text/plain"):
                    raise Rejected("octet_stream_required", 415)
                offset = int(match[2])
                value = bridge.file_store.append_chunk(source, match[1], offset, self.rfile, length)
            except Rejected as exc:
                self.respond(exc.status, {"error": exc.code})
            except OSError:
                self.respond(408, {"error": "request_timeout"})
            except sqlite3.Error:
                LOG.exception("bridge_storage_error")
                self.respond(503, {"error": "storage_unavailable"})
            else:
                self.respond(200, value)

        def do_DELETE(self):
            if not bridge.file_store:
                return self.respond(404, {"error": "not_found"})
            match = FILES_ITEM_PATH.fullmatch(self.path)
            if not match:
                return self.respond(404, {"error": "not_found"})
            try:
                source = self.routed_identity()
                value = bridge.file_store.delete_file(source, match[1])
            except Rejected as exc:
                self.respond(exc.status, {"error": exc.code})
            except sqlite3.Error:
                LOG.exception("bridge_storage_error")
                self.respond(503, {"error": "storage_unavailable"})
            else:
                self.respond(200, value)

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        slots = threading.BoundedSemaphore(32)

        def verify_request(self, request, address):
            return proxy_peer is None or address[0] == proxy_peer

        def get_request(self):
            conn, addr = super().get_request()
            conn.settimeout(10)
            return conn, addr

        def process_request(self, request, address):
            if not self.slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, address)
            except BaseException:
                self.slots.release()
                raise

        def process_request_thread(self, request, address):
            try:
                super().process_request_thread(request, address)
            finally:
                self.slots.release()

    return Server((listen, port), Handler)


def status_command(command):
    def observe(subject):
        value = subprocess.run(command, input=json.dumps(subject), text=True, capture_output=True,
                               timeout=3, check=True)
        return json.loads(value.stdout)
    return observe


def load(path):
    cfg = config(path)
    local = cfg.get("allow_local") is True
    cfg["public_base"] = endpoint(cfg["public_base"], local, origin=True)
    cfg["webhook_url"] = endpoint(cfg["webhook_url"], local)
    for field in ("chat", "bot", "webhook_key"):
        if not isinstance(cfg[field], str) or not cfg[field].strip():
            raise ValueError("invalid_" + field)
    digest = cfg.get("muse_token_sha256")
    token = cfg.get("muse_token")
    if (digest is None) == (token is None):
        raise ValueError("one_muse_token_verifier_required")
    if digest is not None and (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise ValueError("invalid_muse_token_sha256")
    if token is not None and (not isinstance(token, str) or len(token) < 40 or not token.isascii()):
        raise ValueError("invalid_muse_token")
    if {"dot_mcp_key", "grok_send_token_sha256", "dot_callback_dns"} & cfg.keys():
        mcp_key = cfg.get("dot_mcp_key")
        grok_digest = cfg.get("grok_send_token_sha256")
        if not isinstance(mcp_key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", mcp_key):
            raise ValueError("invalid_dot_mcp_key")
        if not isinstance(grok_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", grok_digest):
            raise ValueError("invalid_grok_send_token_sha256")
        muse_digest = digest or hashlib.sha256(token.encode("ascii")).hexdigest()
        if len({muse_digest, grok_digest, hashlib.sha256(mcp_key.encode("ascii")).hexdigest()}) != 3:
            raise ValueError("bridge_credentials_must_be_distinct")
        if cfg.get("dot_callback_dns", "system") not in ("system", "cloudflare"):
            raise ValueError("invalid_dot_callback_dns")
    command = cfg.get("status_command")
    if command is not None and (not isinstance(command, list) or not command
                                or any(not isinstance(part, str) or not part for part in command)):
        raise ValueError("invalid_status_command")
    session = cfg.get("muse_session_id")
    if session is not None and (not isinstance(session, str) or not session.strip()):
        raise ValueError("invalid_muse_session_id")
    muse_gadget = cfg.get("muse_gadget")
    if muse_gadget is not None:
        from .muse_adapter import valid_session_id

        if not isinstance(muse_gadget, dict) or not muse_gadget.keys() <= {"enabled", "session_id", "socket", "inline_image"}:
            raise ValueError("invalid_muse_gadget")
        enabled = muse_gadget.get("enabled")
        if type(enabled) is not bool:
            raise ValueError("invalid_muse_gadget_enabled")
        inline_image = muse_gadget.get("inline_image")
        if inline_image is not None and type(inline_image) is not bool:
            raise ValueError("invalid_muse_gadget_inline_image")
        gadget_session = muse_gadget.get("session_id")
        if enabled and not valid_session_id(gadget_session):
            raise ValueError("invalid_muse_gadget_session_id")
        if gadget_session is not None and not valid_session_id(gadget_session):
            raise ValueError("invalid_muse_gadget_session_id")
        gadget_socket = muse_gadget.get("socket")
        if gadget_socket is not None and (not isinstance(gadget_socket, str) or not gadget_socket.strip()):
            raise ValueError("invalid_muse_gadget_socket")
        if enabled and "dot_mcp_key" not in cfg:
            raise ValueError("muse_gadget_requires_routing")
    grok_cli = cfg.get("grok_cli")
    if grok_cli is not None:
        from .grok_cli_adapter import valid_command, valid_target

        if not isinstance(grok_cli, dict) or not grok_cli.keys() <= {"enabled", "target", "command"}:
            raise ValueError("invalid_grok_cli")
        enabled = grok_cli.get("enabled")
        if type(enabled) is not bool:
            raise ValueError("invalid_grok_cli_enabled")
        cli_target = grok_cli.get("target")
        if enabled and not valid_target(cli_target):
            raise ValueError("invalid_grok_cli_target")
        if cli_target is not None and not valid_target(cli_target):
            raise ValueError("invalid_grok_cli_target")
        cli_command = grok_cli.get("command")
        if cli_command is not None and not valid_command(cli_command):
            raise ValueError("invalid_grok_cli_command")
        if enabled and "dot_mcp_key" not in cfg:
            raise ValueError("grok_cli_requires_routing")
    files_cfg = cfg.get("files")
    if files_cfg is not None:
        if not isinstance(files_cfg, dict) or not files_cfg.keys() <= {
            "enabled", "dir", "max_file_bytes", "max_total_bytes", "ttl_seconds", "chunk_size"
        }:
            raise ValueError("invalid_files_config")
        enabled = files_cfg.get("enabled", True)
        if type(enabled) is not bool:
            raise ValueError("invalid_files_enabled")
        if enabled and "dot_mcp_key" not in cfg:
            raise ValueError("files_requires_routing")
        files_dir = files_cfg.get("dir")
        if files_dir is not None and (not isinstance(files_dir, str) or not files_dir.strip()):
            raise ValueError("invalid_files_dir")
        max_file_bytes = files_cfg.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)
        if type(max_file_bytes) is not int or max_file_bytes < 64 * 1024:
            raise ValueError("invalid_files_max_file_bytes")
        max_total_bytes = files_cfg.get("max_total_bytes", DEFAULT_MAX_TOTAL_BYTES)
        if type(max_total_bytes) is not int or max_total_bytes < max_file_bytes:
            raise ValueError("invalid_files_max_total_bytes")
        ttl_seconds = files_cfg.get("ttl_seconds", DEFAULT_TTL_SECONDS)
        if type(ttl_seconds) not in (int, float) or isinstance(ttl_seconds, bool) or ttl_seconds < 60:
            raise ValueError("invalid_files_ttl_seconds")
        chunk_size = files_cfg.get("chunk_size", DEFAULT_CHUNK_SIZE)
        if type(chunk_size) is not int or not 64 * 1024 <= chunk_size <= 4 * 1024 * 1024:
            raise ValueError("invalid_files_chunk_size")
    peers_cfg = cfg.get("peers")
    if peers_cfg is not None:
        if not isinstance(peers_cfg, dict):
            raise ValueError("invalid_peers")
        if len(peers_cfg) > MAX_PEERS:
            raise ValueError("too_many_peers")
        if peers_cfg and "dot_mcp_key" not in cfg:
            raise ValueError("peers_requires_routing")
        seen_digests = set()
        if "dot_mcp_key" in cfg:
            seen_digests = {
                digest or hashlib.sha256(token.encode("ascii")).hexdigest(),
                cfg["grok_send_token_sha256"],
                hashlib.sha256(cfg["dot_mcp_key"].encode("ascii")).hexdigest(),
            }
        for peer_id, entry in peers_cfg.items():
            if not isinstance(peer_id, str) or PEER_ID_RE.fullmatch(peer_id) is None or peer_id in RESERVED_PEER_IDS:
                raise ValueError("invalid_peer_name")
            if not isinstance(entry, dict) or not entry.keys() <= {"token_sha256", "label", "enabled"}:
                raise ValueError("invalid_peer_config")
            enabled = entry.get("enabled", True)
            if type(enabled) is not bool:
                raise ValueError("invalid_peer_enabled")
            peer_digest = entry.get("token_sha256")
            if not isinstance(peer_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", peer_digest):
                raise ValueError("invalid_peer_token_sha256")
            label = entry.get("label")
            if label is not None:
                if (not isinstance(label, str) or PEER_LABEL_CONTROL.search(label) is not None
                        or not 1 <= len(label.strip()) <= 40):
                    raise ValueError("invalid_peer_label")
            if peer_digest in seen_digests:
                raise ValueError("bridge_credentials_must_be_distinct")
            seen_digests.add(peer_digest)
    return cfg


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8871)
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--proxy-peer")
    args = parser.parse_args()
    tailnet = ipaddress.IPv4Network("100.64.0.0/10")
    if args.listen != "127.0.0.1":
        if not args.proxy_peer or any(ipaddress.IPv4Address(ip) not in tailnet
                                      for ip in (args.listen, args.proxy_peer)):
            parser.error("non-loopback listen requires a specific Tailnet address and proxy peer")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = load(args.config)
    status = status_command(cfg["status_command"]) if cfg.get("status_command") else None
    with closing(open(str(args.database) + ".lock", "a")) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db = Ledger(args.database, cfg["chat"], cfg["bot"], muse_session_id=cfg.get("muse_session_id"))
        db.recover()
        bridge = Bridge(cfg, db, status)
        if "dot_mcp_key" in cfg:
            from .dot_adapter import DotAdapter
            from .dot_events import resolve_openai_callback, signed_post

            dot_key = cfg["dot_mcp_key"]
            muse_cfg = cfg.get("muse_gadget") or {}
            muse_enabled = muse_cfg.get("enabled") is True
            muse_socket = None
            if muse_enabled:
                from .muse_adapter import DEFAULT_SOCKET, MuseAdapter

                raw_socket = muse_cfg.get("socket")
                muse_socket = Path(raw_socket.strip()) if isinstance(raw_socket, str) else DEFAULT_SOCKET
            grok_cli_cfg = cfg.get("grok_cli") or {}
            grok_cli_enabled = grok_cli_cfg.get("enabled") is True
            grok_cli_command = None
            if grok_cli_enabled:
                from .grok_cli_adapter import DEFAULT_COMMAND, GrokCliAdapter

                raw_command = grok_cli_cfg.get("command")
                grok_cli_command = raw_command if isinstance(raw_command, str) else DEFAULT_COMMAND
            binding = (cfg["chat"], cfg["bot"], hashlib.sha256(dot_key.encode("ascii")).hexdigest())
            active_peers = active_peers_from_config(cfg)
            files_cfg = cfg.get("files") or {}
            files_enabled = files_cfg.get("enabled", True) is True
            file_store = None
            if files_enabled:
                raw_files_dir = files_cfg.get("dir")
                file_store = FileStore(
                    str(args.database) + ".files",
                    files_dir=Path(raw_files_dir.strip()).expanduser() if isinstance(raw_files_dir, str) else None,
                    binding=binding,
                    max_file_bytes=files_cfg.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES),
                    max_total_bytes=files_cfg.get("max_total_bytes", DEFAULT_MAX_TOTAL_BYTES),
                    ttl_seconds=files_cfg.get("ttl_seconds", DEFAULT_TTL_SECONDS),
                    chunk_size=files_cfg.get("chunk_size", DEFAULT_CHUNK_SIZE),
                    extra_agents=tuple(active_peers),
                )
            bridge.peers = active_peers
            bridge.file_store = file_store
            bridge.router = Router(
                str(args.database) + ".routes", db, bridge.notify, binding=binding,
                grok_view=bridge.view, wait_slots=bridge.routed_waiters,
                muse_enabled=muse_enabled,
                muse_session_id=muse_cfg.get("session_id") if muse_enabled else None,
                muse_socket=muse_socket,
                grok_cli_enabled=grok_cli_enabled,
                grok_cli_target=grok_cli_cfg.get("target") if grok_cli_enabled else None,
                grok_cli_command=grok_cli_command,
                file_store=file_store,
                peers={pid: {"label": info["label"]} for pid, info in active_peers.items()},
                stop=bridge.stop,
                changed=bridge.changed,
                wake=bridge.wake_worker,
            )
            deliver = (partial(signed_post, resolve=resolve_openai_callback)
                       if cfg.get("dot_callback_dns") == "cloudflare" else signed_post)
            bridge.dot = DotAdapter(
                bridge.router, str(args.database) + ".dot", dot_key,
                deliver=deliver, file_store=file_store,
            )
            if muse_enabled:
                bridge.muse = MuseAdapter(
                    bridge.router, muse_cfg["session_id"],
                    socket_path=muse_socket,
                    file_store=file_store,
                    inline_image=muse_cfg.get("inline_image", True),
                )
            if grok_cli_enabled:
                bridge.grok_cli = GrokCliAdapter(
                    bridge.router, grok_cli_cfg["target"],
                    command=grok_cli_command,
                )
        with make_server(bridge, args.port, args.listen, args.proxy_peer) as server:
            bridge.presence = Presence(db.path)
            wake_r, wake_w = os.pipe()
            os.set_blocking(wake_w, False)

            def shutdown_monitor():
                try:
                    os.read(wake_r, 1)
                except OSError:
                    return
                bridge.stop.set()
                bridge.wake_worker(None)
                server.shutdown()

            threading.Thread(target=shutdown_monitor, daemon=True).start()

            def stop(signum, frame):
                try:
                    os.write(wake_w, b"x")
                except OSError:
                    pass

            for signum in (signal.SIGTERM, signal.SIGINT):
                signal.signal(signum, stop)
            workers = [threading.Thread(target=bridge.worker, daemon=True)]
            if bridge.router:
                targets = (
                    ["dot", "grok"]
                    + (["muse"] if bridge.muse else [])
                    + (["grok_cli"] if bridge.grok_cli else [])
                )
                workers.extend(threading.Thread(target=bridge.route_worker, args=(target,), daemon=True)
                               for target in targets)
            for worker in workers:
                worker.start()
            LOG.info("bridge_ready port=%s", server.server_port)
            try:
                server.serve_forever()
            finally:
                bridge.stop.set()
                bridge.wake_worker(None)
                try:
                    os.write(wake_w, b"x")
                except OSError:
                    pass
                for fd in (wake_w, wake_r):
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                shutdown_deadline = time.monotonic() + 20.0
                for worker in workers:
                    worker.join(timeout=max(0.0, shutdown_deadline - time.monotonic()))


if __name__ == "__main__":
    main()
