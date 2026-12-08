import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
from http.client import HTTPResponse
from io import BytesIO, StringIO
import json
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import quote

from gb_muse import client, dashboard
from gb_muse.dot_adapter import DotAdapter
from gb_muse.files import FileStore, sanitize_filename, sanitize_mime
from gb_muse.grok_cli_adapter import GrokCliAdapter, header_line
from gb_muse.ledger import Ledger, Rejected
from gb_muse.muse_adapter import MuseAdapter, send_via_socket
from gb_muse.router import Router
from gb_muse.server import Bridge, load as load_server_config, make_server


PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


def new_id():
    return secrets.token_hex(16)


class MemorySocket:
    def __init__(self, body):
        self.body = body
        self.written = BytesIO()

    def makefile(self, *_args):
        return BytesIO(self.body)

    def sendall(self, data):
        self.written.write(data)


class MemoryServer:
    def __init__(self, _address, handler):
        self.handler = handler

    def raw_request(self, method, path, headers, body=None):
        items = list(headers.items()) if isinstance(headers, dict) else list(headers)
        if not any(key.lower() == "host" for key, _ in items):
            items.insert(0, ("Host", "bridge.example.com"))
        if body is None:
            raw_body = b""
        elif isinstance(body, (bytes, bytearray)):
            raw_body = bytes(body)
            if not any(key.lower() == "content-type" for key, _ in items):
                items.append(("Content-Type", "application/octet-stream"))
            items.append(("Content-Length", str(len(raw_body))))
        else:
            raw_body = json.dumps(body).encode("utf-8")
            if not any(key.lower() == "content-type" for key, _ in items):
                items.append(("Content-Type", "application/json"))
            items.append(("Content-Length", str(len(raw_body))))
        header_lines = [f"{method} {path} HTTP/1.0", *(f"{key}: {value}" for key, value in items)]
        incoming = MemorySocket(("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1") + raw_body)
        self.handler(incoming, ("127.0.0.1", 41000), self)
        response = HTTPResponse(MemorySocket(incoming.written.getvalue()))
        response.begin()
        payload = response.read()
        return response.status, dict(response.headers.items()), payload

    def request(self, method, path, headers, body=None):
        status, resp_headers, payload = self.raw_request(method, path, headers, body)
        ctype = resp_headers.get("Content-Type", "")
        if payload and "application/json" in ctype:
            return status, json.loads(payload)
        return status, payload


class FileStoreUnitTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.now_value = 1_760_000_000.0
        self.store = FileStore(
            self.dir / "bridge.sqlite3.files",
            binding=("chat", "bot", "dot-hash"),
            now=lambda: self.now_value,
            max_file_bytes=2 * 1024 * 1024,
            max_total_bytes=3 * 1024 * 1024,
            ttl_seconds=3600,
            upload_ttl_seconds=600,
            chunk_size=512 * 1024,
        )

    def test_sanitize_filename_and_mime(self):
        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(sanitize_filename(r"C:\secret\..\.hidden\报告.pdf"), "报告.pdf")
        self.assertEqual(sanitize_filename("...\x00\n"), "file.bin")
        long_name = "中文测试文件名" * 20 + ".txt"
        cleaned = sanitize_filename(long_name)
        self.assertTrue(cleaned.endswith(".txt"))
        self.assertLessEqual(len(cleaned.encode("utf-8")), 180)
        self.assertEqual(sanitize_mime(None, "notes.md"), "text/markdown")
        self.assertEqual(sanitize_mime("application/octet-stream", "photo.png"), "image/png")

    def test_direct_upload_idempotency_and_sha_check(self):
        data = b"hello botbridge\n"
        sha = hashlib.sha256(data).hexdigest()
        upload_id = new_id()
        meta = self.store.save_direct(
            "muse", data, len(data),
            filename="hello.txt", mime_type="text/plain",
            expected_sha256=sha, upload_id=upload_id,
        )
        self.assertEqual(meta["uploader"], "muse")
        self.assertTrue(meta["is_text"])
        self.assertFalse(meta["is_image"])
        dup = self.store.save_direct(
            "muse", data, len(data),
            filename="hello.txt", mime_type="text/plain",
            expected_sha256=sha, upload_id=upload_id,
        )
        self.assertTrue(dup["duplicate"])
        self.assertEqual(dup["file_id"], meta["file_id"])

        with self.assertRaises(Rejected) as ctx:
            self.store.save_direct("muse", data, len(data), filename="other.txt", upload_id=upload_id)
        self.assertEqual(ctx.exception.code, "upload_id_conflict")

        with self.assertRaises(Rejected) as bad_sha:
            self.store.save_direct("muse", data, len(data), filename="bad.txt", expected_sha256="0" * 64)
        self.assertEqual(bad_sha.exception.code, "sha256_mismatch")

    def test_magic_byte_image_validation_and_utf8_safe_slicing(self):
        fake_png = self.store.save_direct(
            "grok", b"not actually a png", 18,
            filename="fake.png", mime_type="image/png",
        )
        self.assertFalse(fake_png["is_image"])

        real_png = self.store.save_direct(
            "grok", PNG_1X1, len(PNG_1X1),
            filename="chart.png", mime_type="image/png",
        )
        self.assertTrue(real_png["is_image"])
        self.assertFalse(real_png["is_text"])

        chinese_text = "你好世界测试文本" * 10
        raw_utf8 = chinese_text.encode("utf-8")
        text_meta = self.store.save_direct("muse", raw_utf8, len(raw_utf8), filename="cn.txt")
        self.assertTrue(text_meta["is_text"])

        # Read with a max_bytes that cuts straight through a 3-byte UTF-8 character (e.g. 5 bytes).
        parts = []
        offset = 0
        while True:
            chunk = self.store.read_slice(text_meta["file_id"], mode="text", offset=offset, max_bytes=5)
            parts.append(chunk["content"])
            self.assertLessEqual(chunk["bytes_read"], 5)
            offset = chunk["next_offset"]
            if chunk["eof"]:
                break
        self.assertEqual("".join(parts), chinese_text)

    def test_chunked_upload_retry_conflict_and_complete(self):
        data = secrets.token_bytes(700 * 1024)
        sha = hashlib.sha256(data).hexdigest()
        upload_id = new_id()
        init = self.store.init_upload(
            "grok", upload_id, filename="archive.bin",
            total_size=len(data), expected_sha256=sha,
        )
        self.assertEqual(init["uploaded_bytes"], 0)

        first = data[:512 * 1024]
        second = data[512 * 1024:]

        # Wrong offset rejected
        with self.assertRaises(Rejected) as bad_off:
            self.store.append_chunk("grok", upload_id, 100, second, len(second))
        self.assertEqual(bad_off.exception.code, "chunk_offset_mismatch")

        res1 = self.store.append_chunk("grok", upload_id, 0, first, len(first))
        self.assertEqual(res1["uploaded_bytes"], len(first))

        # Idempotent retry of same chunk
        dup1 = self.store.append_chunk("grok", upload_id, 0, first, len(first))
        self.assertTrue(dup1["duplicate"])

        # Conflicting bytes at already-written offset rejected
        with self.assertRaises(Rejected) as conflict:
            self.store.append_chunk("grok", upload_id, 0, b"X" * len(first), len(first))
        self.assertEqual(conflict.exception.code, "chunk_conflict")

        res2 = self.store.append_chunk("grok", upload_id, len(first), second, len(second))
        self.assertEqual(res2["uploaded_bytes"], len(data))

        meta = self.store.complete_upload("grok", upload_id)
        self.assertEqual(meta["size_bytes"], len(data))
        self.assertEqual(meta["sha256"], sha)
        # Idempotent complete
        meta2 = self.store.complete_upload("grok", upload_id)
        self.assertTrue(meta2["duplicate"])
        self.assertEqual(meta2["file_id"], meta["file_id"])

    def test_quota_delete_ownership_and_expiration_cleanup(self):
        big1 = b"a" * (1600 * 1024)
        m1 = self.store.save_direct("muse", big1, len(big1), filename="big1.bin")
        # Another 1600 KiB exceeds 3 MiB max_total_bytes
        with self.assertRaises(Rejected) as quota_err:
            self.store.save_direct("grok", big1, len(big1), filename="big2.bin")
        self.assertEqual(quota_err.exception.code, "storage_quota_exceeded")

        # Only uploader can delete
        with self.assertRaises(Rejected) as forbid:
            self.store.delete_file("grok", m1["file_id"])
        self.assertEqual(forbid.exception.code, "file_forbidden")

        self.store.delete_file("muse", m1["file_id"])
        self.assertFalse((self.store.blobs_dir / f"{m1['file_id']}.blob").exists())

        # Expiration cleanup removes blob and orphan upload part
        m2 = self.store.save_direct("dot", b"temp", 4, filename="temp.txt")
        up_id = new_id()
        self.store.init_upload("muse", up_id, filename="orphan.bin")
        self.assertTrue((self.store.blobs_dir / f"{m2['file_id']}.blob").exists())
        self.assertTrue((self.store.uploads_dir / f"{up_id}.part").exists())

        self.now_value += 4000
        cleaned = self.store.cleanup_expired(force=True)
        self.assertEqual(cleaned, 2)
        self.assertFalse((self.store.blobs_dir / f"{m2['file_id']}.blob").exists())
        self.assertFalse((self.store.uploads_dir / f"{up_id}.part").exists())


class MultiAgentFileIntegrationTests(unittest.TestCase):
    muse_token = "m" * 48
    grok_token = "g" * 48
    mcp_key = "d" * 48
    callback = "https://connectors.api.openai.com/events"

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.now_value = 1_760_000_000.0
        self.dot_events = []
        self.muse_socket_calls = []
        self.grok_cli_calls = []
        self.reject_muse_image = False

        self.cfg = {
            "chat": "muse-side-chat",
            "bot": "grok-bot",
            "public_base": "https://bridge.example.com",
            "webhook_url": "https://grok.example.com/wake",
            "webhook_key": "fixture-webhook-key",
            "muse_token_sha256": hashlib.sha256(self.muse_token.encode()).hexdigest(),
            "grok_send_token_sha256": hashlib.sha256(self.grok_token.encode()).hexdigest(),
            "dot_mcp_key": self.mcp_key,
        }
        binding = (self.cfg["chat"], self.cfg["bot"], hashlib.sha256(self.mcp_key.encode()).hexdigest())
        self.db_base = self.dir / "bridge.sqlite3"
        self.ledger = Ledger(self.db_base, self.cfg["chat"], self.cfg["bot"])
        self.file_store = FileStore(
            str(self.db_base) + ".files",
            binding=binding,
            now=lambda: self.now_value,
            chunk_size=512 * 1024,
        )
        self.bridge = Bridge(self.cfg, self.ledger, file_store=self.file_store)
        self.router = Router(
            str(self.db_base) + ".routes", self.ledger, self.bridge.notify,
            binding=binding, now=lambda: self.now_value,
            muse_enabled=True, muse_session_id="muse-session-1",
            grok_cli_enabled=True, grok_cli_target="grok-bot-uuid",
            file_store=self.file_store,
            stop=self.bridge.stop, changed=self.bridge.changed, wake=self.bridge.wake_worker,
        )

        def deliver_dot(url, secret, sub_id, event_id, body):
            self.dot_events.append(body)
            return 204, None

        self.dot = DotAdapter(
            self.router, str(self.db_base) + ".dot", self.mcp_key,
            deliver=deliver_dot, file_store=self.file_store, now=lambda: self.now_value,
        )

        def deliver_muse(socket_path, session_id, message, *, image=None):
            self.muse_socket_calls.append({"session_id": session_id, "message": message, "image": image})
            if image is not None and self.reject_muse_image:
                return "accepted", "msg-fallback", None
            return "accepted", f"muse-msg-{len(self.muse_socket_calls)}", None

        self.muse_adapter = MuseAdapter(
            self.router, "muse-session-1",
            socket_path=self.dir / "muse.sock",
            deliver=deliver_muse,
            probe=lambda _p: {"connected": True, "muse_name": "月薪", "error": None},
            file_store=self.file_store,
            inline_image=True,
            now=lambda: self.now_value,
        )

        def deliver_grok(_cmd, target, message):
            self.grok_cli_calls.append({"target": target, "message": message})
            return "accepted", f"grok-msg-{len(self.grok_cli_calls)}", None

        self.grok_adapter = GrokCliAdapter(
            self.router, "grok-bot-uuid",
            deliver=deliver_grok,
            reconcile=lambda *_a: ("not_found", None, None),
            probe=lambda *_a: {"connected": True, "bot_id": "grok-bot-uuid", "bot_name": "Grok", "error": None},
            now=lambda: self.now_value,
        )
        self.bridge.router = self.router
        self.bridge.dot = self.dot
        self.bridge.muse = self.muse_adapter
        self.bridge.grok_cli = self.grok_adapter
        with patch("gb_muse.server.ThreadingHTTPServer", MemoryServer):
            self.http = make_server(self.bridge, 0)

    def muse_headers(self):
        return {"Authorization": f"Bearer {self.muse_token}", "X-Bridge-Chat": self.cfg["chat"]}

    def grok_headers(self):
        return {"Authorization": f"Bearer {self.grok_token}"}

    def subscribe_dot(self):
        for event in ("bridge.request.created", "bridge.request.answered"):
            with patch.object(self.dot, "verify_callback", return_value=None):
                status, _ = self.http.request("POST", self.dot.mcp_path, {}, {
                    "jsonrpc": "2.0", "id": 1, "method": "events/subscribe",
                    "params": {
                        "name": event, "arguments": {},
                        "delivery": {
                            "mode": "webhook",
                            "url": self.callback,
                            "secret": "whsec_" + base64.b64encode(b"x" * 32).decode("ascii"),
                        },
                    },
                })
                self.assertEqual(status, 200)

    def test_http_file_endpoints_range_and_health(self):
        payload = "测试中文文件上传与Range下载\n".encode("utf-8") * 50
        sha = hashlib.sha256(payload).hexdigest()
        status, uploaded = self.http.request(
            "POST", "/v2/files",
            {
                **self.muse_headers(),
                "X-File-Name": quote("测试报告.txt"),
                "X-File-Mime": "text/plain",
                "X-File-Sha256": sha,
                "X-Upload-Id": new_id(),
            },
            payload,
        )
        self.assertEqual(status, 201)
        fid = uploaded["file_id"]
        self.assertEqual(uploaded["filename"], "测试报告.txt")

        # Shared vault: Grok can list and download Muse's uploaded file
        status, listed = self.http.request("GET", "/v2/files?limit=10", self.grok_headers())
        self.assertEqual(status, 200)
        self.assertEqual(listed["files"][0]["file_id"], fid)

        # Range request returns 206 partial content
        status, headers, partial = self.http.raw_request(
            "GET", f"/v2/files/{fid}/content",
            {**self.grok_headers(), "Range": "bytes=0-11"},
        )
        self.assertEqual(status, 206)
        self.assertEqual(partial, payload[:12])
        self.assertEqual(headers["X-File-Sha256"], sha)
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")

        # Unsatisfiable range returns 416
        status, _ = self.http.request(
            "GET", f"/v2/files/{fid}/content",
            {**self.grok_headers(), "Range": f"bytes={len(payload) + 10}-"},
        )
        self.assertEqual(status, 416)

        # Health includes file stats
        status, health = self.http.request("GET", "/v2/health", self.muse_headers())
        self.assertEqual(status, 200)
        self.assertTrue(health["files"]["enabled"])
        self.assertEqual(health["files"]["count"], 1)
        self.assertEqual(health["files"]["total_bytes"], len(payload))

        # Grok cannot delete Muse's file; Muse can
        status, _ = self.http.request("DELETE", f"/v2/files/{fid}", self.grok_headers())
        self.assertEqual(status, 403)
        status, deleted = self.http.request("DELETE", f"/v2/files/{fid}", self.muse_headers())
        self.assertEqual(status, 200)
        self.assertEqual(deleted["state"], "deleted")

    def test_three_hop_relay_and_dot_mcp_multimodal_read_and_upload(self):
        self.subscribe_dot()

        # 1. Muse uploads a Chinese text note + a PNG chart, sends to Grok
        txt_bytes = "阶段总结：第1周完成，第2周待核对。".encode("utf-8")
        _, txt_meta = self.http.request(
            "POST", "/v2/files",
            {**self.muse_headers(), "X-File-Name": quote("summary.md")},
            txt_bytes,
        )
        _, img_meta = self.http.request(
            "POST", "/v2/files",
            {**self.muse_headers(), "X-File-Name": quote("chart.png"), "X-File-Mime": "image/png"},
            PNG_1X1,
        )
        req1 = new_id()
        status, _ = self.http.request(
            "POST", "/v2/requests", self.muse_headers(),
            {"request_id": req1, "to": "grok", "text": "请转交或复核附件。",
             "attachments": [txt_meta["file_id"], img_meta["file_id"]]},
        )
        self.assertEqual(status, 200)
        self.assertTrue(self.grok_adapter.dispatch())
        grok_msg = self.grok_cli_calls[-1]["message"]
        self.assertTrue(grok_msg.startswith(header_line({"source": "muse", "kind": "request", "request_id": req1})))
        self.assertIn(txt_meta["file_id"], grok_msg)
        self.assertIn(img_meta["file_id"], grok_msg)
        self.assertIn("grok file download", grok_msg)

        # 2. Grok zero-copy relays both file_ids to Dot
        req2 = new_id()
        status, _ = self.http.request(
            "POST", "/v2/requests", self.grok_headers(),
            {"request_id": req2, "to": "dot", "text": "请 Dot 查看图片与文档。",
             "attachments": [txt_meta["file_id"], img_meta["file_id"]]},
        )
        self.assertEqual(status, 200)
        self.assertTrue(self.dot.dispatch())
        dot_event = self.dot_events[-1]
        self.assertEqual(dot_event["name"], "bridge.request.created")
        self.assertEqual(len(dot_event["data"]["attachments"]), 2)

        # Dot lists tools & reads text + native image block via MCP
        _, tools_resp = self.http.request("POST", self.dot.mcp_path, {}, {
            "jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {},
        })
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertTrue({"list_files", "read_file", "upload_file", "upload_file_chunk"} <= tool_names)

        _, read_txt = self.http.request("POST", self.dot.mcp_path, {}, {
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"file_id": txt_meta["file_id"], "mode": "auto"}},
        })
        self.assertEqual(read_txt["result"]["structuredContent"]["content"], "阶段总结：第1周完成，第2周待核对。")

        _, read_img = self.http.request("POST", self.dot.mcp_path, {}, {
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"file_id": img_meta["file_id"], "mode": "auto"}},
        })
        content_blocks = read_img["result"]["content"]
        self.assertEqual(content_blocks[0]["type"], "image")
        self.assertEqual(content_blocks[0]["mimeType"], "image/png")
        self.assertEqual(base64.b64decode(content_blocks[0]["data"]), PNG_1X1)

        # 3. Dot uploads a reply file via MCP upload_file and calls submit_reply with attachment -> Grok receives
        _, dot_up = self.http.request("POST", self.dot.mcp_path, {}, {
            "jsonrpc": "2.0", "id": 13, "method": "tools/call",
            "params": {
                "name": "upload_file",
                "arguments": {"filename": "review.md", "content": "# Dot 复核结果\n通过", "encoding": "utf8"},
            },
        })
        reply_fid = dot_up["result"]["structuredContent"]["file_id"]
        _, sub_resp = self.http.request("POST", self.dot.mcp_path, {}, {
            "jsonrpc": "2.0", "id": 14, "method": "tools/call",
            "params": {
                "name": "submit_reply",
                "arguments": {
                    "request_id": req2,
                    "reply_token": dot_event["data"]["reply_token"],
                    "reply": "已复核完毕，见附件。",
                    "attachments": [reply_fid],
                },
            },
        })
        self.assertFalse(sub_resp["result"]["isError"])
        self.assertTrue(self.grok_adapter.dispatch())
        self.assertIn(reply_fid, self.grok_cli_calls[-1]["message"])

    def test_dot_mcp_chunked_upload_and_muse_native_inline_image(self):
        self.subscribe_dot()
        # Dot uploads a PNG in chunks via upload_file_chunk, sends to Muse
        up_id = new_id()
        half = len(PNG_1X1) // 2
        sha = hashlib.sha256(PNG_1X1).hexdigest()
        for idx, params in enumerate((
            {"action": "init", "upload_id": up_id, "filename": "dot-chart.png",
             "mime_type": "image/png", "total_size": len(PNG_1X1), "sha256": sha},
            {"action": "append", "upload_id": up_id, "offset": 0,
             "content": base64.b64encode(PNG_1X1[:half]).decode("ascii"), "encoding": "base64"},
            {"action": "append", "upload_id": up_id, "offset": half,
             "content": base64.b64encode(PNG_1X1[half:]).decode("ascii"), "encoding": "base64"},
            {"action": "complete", "upload_id": up_id},
        )):
            _, res = self.http.request("POST", self.dot.mcp_path, {}, {
                "jsonrpc": "2.0", "id": 20 + idx, "method": "tools/call",
                "params": {"name": "upload_file_chunk", "arguments": params},
            })
            self.assertFalse(res["result"]["isError"])
        dot_img_id = res["result"]["structuredContent"]["file_id"]

        req_id = new_id()
        _, send_res = self.http.request("POST", self.dot.mcp_path, {}, {
            "jsonrpc": "2.0", "id": 30, "method": "tools/call",
            "params": {
                "name": "send_request",
                "arguments": {"to": "muse", "request_id": req_id, "text": "请看这张图", "attachments": [dot_img_id]},
            },
        })
        self.assertFalse(send_res["result"]["isError"])
        self.assertTrue(self.muse_adapter.dispatch())
        muse_call = self.muse_socket_calls[-1]
        self.assertIsNotNone(muse_call["image"])
        self.assertEqual(muse_call["image"]["mime_type"], "image/png")
        self.assertEqual(base64.b64decode(muse_call["image"]["data_base64"]), PNG_1X1)
        self.assertIn("已随本消息内嵌图片", muse_call["message"])
        self.assertIn(f"muse file download {dot_img_id}", muse_call["message"])

    def test_muse_socket_inline_image_fallback_to_text(self):
        sock_path = self.dir / "fake_muse.sock"
        sent_payloads = []

        def fake_exchange(_path, payload, _timeout):
            sent_payloads.append(payload)
            if "image" in payload:
                return {"ok": False, "error": "unexpected image field"}
            return {"ok": True, "status": 200, "response": {"session_id": "muse-session-1", "message_id": "m99"}}

        img = {"filename": "pic.png", "mime_type": "image/png", "data_base64": base64.b64encode(PNG_1X1).decode()}
        with patch("gb_muse.muse_adapter._exchange", side_effect=fake_exchange):
            outcome, msg_id, err = send_via_socket(sock_path, "muse-session-1", "附带图片测试", image=img)
        self.assertEqual((outcome, msg_id, err), ("accepted", "m99", None))
        self.assertEqual(len(sent_payloads), 2)
        self.assertIn("image", sent_payloads[0])
        self.assertNotIn("image", sent_payloads[1])

        # TimeoutError must return retry without falling back to text-only duplicate send.
        with patch("gb_muse.muse_adapter._exchange", side_effect=TimeoutError()) as mock_ex:
            outcome, msg_id, err = send_via_socket(sock_path, "muse-session-1", "超时测试", image=img)
        self.assertEqual((outcome, msg_id, err), ("retry", None, "TimeoutError"))
        self.assertEqual(mock_ex.call_count, 1)

    def test_client_cli_ask_with_file_retry_and_large_chunked_file_ops(self):
        muse_cfg = self.dir / "muse.json"
        muse_cfg.write_text(json.dumps({
            "base": "https://bridge.example.com",
            "chat": self.cfg["chat"],
            "token": self.muse_token,
        }), encoding="utf-8")
        muse_cfg.chmod(0o600)

        grok_cfg = self.dir / "grok-outbound.json"
        grok_cfg.write_text(json.dumps({
            "base": "https://bridge.example.com",
            "token": self.grok_token,
        }), encoding="utf-8")
        grok_cfg.chmod(0o600)

        # Large file (> 512 KiB) triggers chunked upload
        big_src = self.dir / "dataset.bin"
        big_bytes = secrets.token_bytes(600 * 1024)
        big_src.write_bytes(big_bytes)

        class FakeResponse:
            def __init__(self, status, headers, raw):
                self.status = status
                self.headers = headers
                self._stream = BytesIO(raw)

            def read(self, n=-1):
                return self._stream.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class BridgeOpener:
            def __init__(self, server_http):
                self.server_http = server_http

            def open(self, req, timeout=20):
                url = req.full_url
                path = url.split("https://bridge.example.com", 1)[1]
                headers = dict(req.header_items())
                status, resp_headers, raw = self.server_http.raw_request(req.get_method(), path, headers, req.data)
                if status >= 400:
                    import urllib.error
                    from email.message import Message
                    msg = Message()
                    for k, v in resp_headers.items():
                        msg[k] = v
                    raise urllib.error.HTTPError(url, status, "err", msg, BytesIO(raw))
                return FakeResponse(status, resp_headers, raw)

        def run_cli(*argv):
            out, err = StringIO(), StringIO()
            with patch.object(sys, "argv", ["client.py", *argv]), \
                 patch("urllib.request.build_opener", return_value=BridgeOpener(self.http)), \
                 redirect_stdout(out), redirect_stderr(err):
                code = client.main()
            return code, out.getvalue(), err.getvalue()

        code, out, err = run_cli("--config", str(muse_cfg), "muse", "ask", "--to", "grok", "--file", str(big_src), "--text", "请查收大文件")
        self.assertEqual(code, 0, out + err)
        ask_resp = json.loads(out)
        self.assertEqual(ask_resp["delivery"], "muse_gadget")
        op_id = json.loads(err.splitlines()[0])["operation"]

        # Verify Grok lists and downloads the file via client CLI with SHA-256 verification
        code, out, err = run_cli("--config", str(grok_cfg), "grok", "file", "list")
        self.assertEqual(code, 0, out + err)
        files = json.loads(out)["files"]
        self.assertEqual(len(files), 1)
        fid = files[0]["file_id"]

        dl_dir = self.dir / "downloads"
        code, out, err = run_cli("--config", str(grok_cfg), "grok", "file", "download", fid, "--out-dir", str(dl_dir))
        self.assertEqual(code, 0, out + err)
        saved_path = dl_dir / "dataset.bin"
        self.assertEqual(saved_path.read_bytes(), big_bytes)

        # Refuses overwrite without --force
        code, out, _ = run_cli("--config", str(grok_cfg), "grok", "file", "download", fid, "--out", str(saved_path))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["error"], "file_already_exists")

        # Retry ask replays using stored attachment id without re-uploading
        with patch("gb_muse.client.upload_file_to_bridge", side_effect=AssertionError("should not re-upload")):
            code, out, _ = run_cli("--config", str(muse_cfg), "muse", "retry", op_id)
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["duplicate"])

        # Smaller server chunk_size (64 KiB) triggers automatic fallback from direct 413 to chunked upload
        small_chunk_store = FileStore(
            self.dir / "small_chunk.files",
            binding=self.file_store.database and ("muse-side-chat", "grok-bot", hashlib.sha256(self.mcp_key.encode()).hexdigest()),
            chunk_size=64 * 1024,
        )
        orig_store = self.bridge.file_store
        self.bridge.file_store = small_chunk_store
        try:
            medium_src = self.dir / "medium.bin"
            medium_bytes = secrets.token_bytes(100 * 1024)
            medium_src.write_bytes(medium_bytes)
            code, out, err = run_cli("--config", str(muse_cfg), "muse", "file", "upload", str(medium_src))
            self.assertEqual(code, 0, out + err)
            up_meta = json.loads(out)
            self.assertEqual(up_meta["size_bytes"], len(medium_bytes))
            self.assertEqual(up_meta["sha256"], hashlib.sha256(medium_bytes).hexdigest())
        finally:
            self.bridge.file_store = orig_store

    def test_dashboard_and_config_validation(self):
        self.file_store.save_direct("muse", b"secret file content", 19, filename="secret.txt")
        routing = dashboard.routing_status(self.db_base, self.now_value)
        self.assertIsNotNone(routing["files"])
        self.assertEqual(routing["files"]["count"], 1)
        self.assertEqual(routing["files"]["total_bytes"], 19)
        self.assertNotIn("secret file content", json.dumps(routing))

        cfg_path = self.dir / "bridge.json"
        cfg_path.write_text(json.dumps({
            **self.cfg,
            "files": {"enabled": True, "max_file_bytes": 1024 * 1024, "max_total_bytes": 2 * 1024 * 1024,
                      "ttl_seconds": 3600, "chunk_size": 512 * 1024},
            "muse_gadget": {"enabled": True, "session_id": "muse-session-1", "inline_image": False},
        }), encoding="utf-8")
        cfg_path.chmod(0o600)
        loaded = load_server_config(cfg_path)
        self.assertFalse(loaded["muse_gadget"]["inline_image"])
        self.assertEqual(loaded["files"]["max_file_bytes"], 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
