"""Loopback HTTP service. Put HTTPS at the reverse proxy."""

import argparse
from contextlib import closing
import fcntl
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

from .client import APIError, MAX_BODY, config, endpoint, post
from .ledger import Ledger, Rejected
from .presence import Presence


LOG = logging.getLogger("gb_muse")
SCRIPT = Path(__file__).with_name("client.py")
ID = re.compile(r"[0-9a-f]{32}")
POLL_SECONDS = 12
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
从 bridge_base + /client.py 下载 helper，运行前核对 SHA-256 等于 helper_sha256。
为本次唤醒建立独立临时目录，用 0600 权限保存名为 grok.json 的 JSON 配置，字段
base=bridge_base、wake=wake_id、token=helper_token。请勿在聊天输出凭据。
运行 python3 client.py --config grok.json grok wait 领取。本次首条正文同时附在
WebHook 的 first_message.text，领取响应是执行依据。领取成功后，每条独立委托按
request_id 回传，正文用 stdin：python3 client.py --config grok.json grok answer REQUEST_ID。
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


class Bridge:
    def __init__(self, cfg, ledger, status=None):
        self.cfg = cfg
        self.db = ledger
        self.status = status
        self.stop = threading.Event()
        self.changed = threading.Condition()
        self.script = SCRIPT.read_bytes()
        self.presence = None

    def notify(self):
        with self.changed:
            self.changed.notify_all()

    def observe(self, subject):
        if not self.status or not subject["platform_id"]:
            return {}
        try:
            result = self.status(subject)
        except (OSError, subprocess.SubprocessError, ValueError):
            LOG.warning("status_unavailable wake=%s", subject["wake_id"])
            return {}
        return result if isinstance(result, dict) else {}

    def dispatch(self, run):
        payload = {
            "event": "gb_muse_request",
            "wake_id": run["id"],
            "helper_token": run["secret"],
            "bridge_base": self.cfg["public_base"],
            "helper_sha256": hashlib.sha256(self.script).hexdigest(),
            "first_message": {"request_id": run["request_id"], "text": run["body"], "reply_to": run["reply_to"]},
            "instructions": WAKE_INSTRUCTIONS,
        }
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
                run = self.db.next_wake()
                if run:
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
            self.stop.wait(0.5)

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
        value = self.view(request_id)
        if self.presence:
            self.presence.muse(request_id, wait_id, value["state"])
        return value

    def pull_helper(self, wake, token, owner, body):
        value = self.db.pull(wake, token, owner, body["pull_id"], body["limit"])
        if self.presence:
            self.presence.helper(wake, value["state"])
        return value

    def handle(self, path, token, body):
        route = tuple(path.split("/")[2:])
        if not path.startswith("/v1/") or route not in FIELDS:
            raise Rejected("not_found", 404)
        role, action = route
        if role == "muse":
            expected = self.cfg.get("muse_token_sha256")
            if expected:
                provided = hashlib.sha256(token.encode("ascii")).hexdigest()
            else:
                expected = self.cfg["muse_token"]
                provided = token
            if not secrets.compare_digest(provided, expected):
                raise Rejected("unauthorized", 401)
            if body.pop("chat", None) != self.cfg["chat"]:
                raise Rejected("wrong_chat", 403)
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
            return self.view(body["request_id"], recovery=True)
        if action == "pull":
            result = self.long_poll(lambda: self.pull_helper(wake, token, owner, body),
                                    {"pending"})
            if result["state"] == "ready":
                LOG.info("helper_pull wake=%s op=%s requests=%s", wake, body["pull_id"],
                         ",".join(message["request_id"] for message in result["messages"]))
            return result
        if action == "submit":
            result = self.db.submit(body["request_id"], body["text"], body.get("reply_to"), body.get("wait_id"))
        elif action == "answer":
            result = self.db.answer(wake, token, owner, body["result_id"], body["request_id"],
                                    body["kind"], body["text"], body.get("reuses"))
            if self.presence:
                self.presence.helper(wake, "answer")
        else:
            result = self.db.acknowledge(body["request_id"], body["result_id"])
        LOG.info("%s request=%s duplicate=%s", action, body["request_id"], result.get("duplicate", False))
        self.notify()
        return result


def make_server(bridge, port, listen="127.0.0.1", proxy_peer=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, status, value):
            raw = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "text/x-python" if isinstance(value, bytes) else "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-GB-Muse", "1")
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                pass

        def do_GET(self):
            if self.path == "/client.py":
                self.respond(200, bridge.script)
            elif self.path == "/health":
                self.respond(200, {"state": "ready"})
            else:
                self.respond(404, {"error": "not_found"})

        def do_POST(self):
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer ") or not auth.isascii():
                return self.respond(401, {"error": "unauthorized"})
            size = self.headers.get("Content-Length", "")
            if (self.headers.get("Transfer-Encoding") or not size.isascii() or not size.isdecimal()
                    or len(size) > 7 or not 0 < int(size) <= MAX_BODY):
                return self.respond(413, {"error": "invalid_size"})
            if self.headers.get_content_type() != "application/json":
                return self.respond(415, {"error": "json_required"})
            try:
                raw = self.rfile.read(int(size))
                body = json.loads(raw)
                if len(raw) != int(size) or not isinstance(body, dict):
                    raise Rejected("invalid_body", 400)
                value = bridge.handle(self.path, auth[7:], body)
            except Rejected as exc:
                self.respond(exc.status, {"error": exc.code})
            except (ValueError, UnicodeError):
                self.respond(400, {"error": "invalid_json"})
            except OSError:
                self.respond(408, {"error": "request_timeout"})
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
    command = cfg.get("status_command")
    if command is not None and (not isinstance(command, list) or not command
                                or any(not isinstance(part, str) or not part for part in command)):
        raise ValueError("invalid_status_command")
    session = cfg.get("muse_session_id")
    if session is not None and (not isinstance(session, str) or not session.strip()):
        raise ValueError("invalid_muse_session_id")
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
        with make_server(bridge, args.port, args.listen, args.proxy_peer) as server:
            bridge.presence = Presence(db.path)
            def stop(signum, frame):
                bridge.stop.set()
                bridge.notify()
                threading.Thread(target=server.shutdown, daemon=True).start()
            for signum in (signal.SIGTERM, signal.SIGINT):
                signal.signal(signum, stop)
            worker = threading.Thread(target=bridge.worker, daemon=True)
            worker.start()
            LOG.info("bridge_ready port=%s", server.server_port)
            try:
                server.serve_forever()
            finally:
                bridge.stop.set()
                worker.join(timeout=22)


if __name__ == "__main__":
    main()
