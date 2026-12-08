import base64
import hashlib
from http.client import HTTPResponse
from io import BytesIO
import json
import os
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import urllib.error

from gb_muse import client, dashboard, dot_adapter, mcp_server
from gb_muse.dot_adapter import DotAdapter
from gb_muse.files import FileStore
from gb_muse.grok_cli_adapter import GrokCliAdapter, _matches_expected_header, header_line
from gb_muse.ledger import Ledger
from gb_muse.muse_adapter import MuseAdapter, format_message as muse_format_message
from gb_muse.router import Router
from gb_muse.server import Bridge, active_peers_from_config, load as load_server_config, make_server


def identifier():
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

    def raw_request(self, method, path, headers, body_bytes=b""):
        items = list(headers.items()) if isinstance(headers, dict) else list(headers)
        if not any(key.lower() == "host" for key, _ in items):
            items.insert(0, ("Host", "bridge.example.com"))
        if body_bytes and not any(key.lower() == "content-length" for key, _ in items):
            items.append(("Content-Length", str(len(body_bytes))))
        header_lines = [f"{method} {path} HTTP/1.0", *(f"{key}: {value}" for key, value in items)]
        incoming = MemorySocket(("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1") + body_bytes)
        self.handler(incoming, ("127.0.0.1", 41000), self)
        response = HTTPResponse(MemorySocket(incoming.written.getvalue()))
        response.begin()
        raw = response.read()
        return response.status, response.headers, raw

    def request(self, method, path, headers, body):
        items = list(headers.items()) if isinstance(headers, dict) else list(headers)
        if body is None:
            raw_body = b""
        else:
            raw_body = json.dumps(body).encode("utf-8")
            if not any(key.lower() == "content-type" for key, _ in items):
                items.append(("Content-Type", "application/json"))
            items.append(("Content-Length", str(len(raw_body))))
        status, _, raw = self.raw_request(method, path, items, raw_body)
        return status, json.loads(raw) if raw else None


class MemoryUrlOpener:
    """Adapt urllib.request.build_opener() calls onto an in-memory MemoryServer."""

    def __init__(self, server, base):
        self.server = server
        self.base = base.rstrip("/")

    def open(self, req, timeout=None):
        assert req.full_url.startswith(self.base)
        path = req.full_url[len(self.base):] or "/"
        headers = {k: v for k, v in req.header_items()}
        body = req.data if req.data is not None else b""
        status, resp_headers, raw = self.server.raw_request(req.get_method(), path, headers, body)
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "error", resp_headers, BytesIO(raw))

        class _Resp(BytesIO):
            def __init__(self, payload, code, hdrs):
                super().__init__(payload)
                self.status = code
                self.headers = hdrs

        return _Resp(raw, status, resp_headers)


class PeerConfigTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.muse_tok = "m" * 48
        self.grok_tok = "g" * 48
        self.dot_key = "d" * 48
        self.codex_tok = "c" * 48
        self.claude_tok = "l" * 48
        self.base_cfg = {
            "public_base": "https://bridge.example.com",
            "webhook_url": "https://grok.example.com/wake",
            "webhook_key": "hook-key",
            "chat": "muse-chat",
            "bot": "grok-bot",
            "muse_token_sha256": hashlib.sha256(self.muse_tok.encode()).hexdigest(),
            "grok_send_token_sha256": hashlib.sha256(self.grok_tok.encode()).hexdigest(),
            "dot_mcp_key": self.dot_key,
        }

    def _write_cfg(self, name, payload, mode=0o600):
        path = self.dir / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(path, mode)
        return path

    def test_server_load_validates_peers_and_distinct_credentials(self):
        cfg = {
            **self.base_cfg,
            "peers": {
                "codex": {
                    "token_sha256": hashlib.sha256(self.codex_tok.encode()).hexdigest(),
                    "label": "Codex",
                    "enabled": True,
                },
                "claude": {
                    "token_sha256": hashlib.sha256(self.claude_tok.encode()).hexdigest(),
                    "enabled": False,
                },
            },
        }
        loaded = load_server_config(self._write_cfg("valid.json", cfg))
        active = active_peers_from_config(loaded)
        self.assertEqual(list(active), ["codex"])
        self.assertEqual(active["codex"]["label"], "Codex")

        # Empty peers dict is allowed even without dot_mcp_key, non-empty requires routing.
        no_route = {k: v for k, v in self.base_cfg.items() if k not in ("dot_mcp_key", "grok_send_token_sha256")}
        load_server_config(self._write_cfg("empty_peers.json", {**no_route, "peers": {}}))
        with self.assertRaisesRegex(ValueError, "peers_requires_routing"):
            load_server_config(self._write_cfg("no_route.json", {
                **no_route,
                "peers": {"codex": {"token_sha256": hashlib.sha256(self.codex_tok.encode()).hexdigest()}},
            }))

        # Invalid peers shapes, names, reserved names, labels, counts, duplicate hashes.
        bad_cases = [
            ({**self.base_cfg, "peers": []}, "invalid_peers"),
            ({**self.base_cfg, "peers": {"Muse": {"token_sha256": "a" * 64}}}, "invalid_peer_name"),
            ({**self.base_cfg, "peers": {"inbox": {"token_sha256": "a" * 64}}}, "invalid_peer_name"),
            ({**self.base_cfg, "peers": {"muse": {"token_sha256": "a" * 64}}}, "invalid_peer_name"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": "a" * 64, "extra": 1}}}, "invalid_peer_config"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": "a" * 64, "enabled": "yes"}}}, "invalid_peer_enabled"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": "short"}}}, "invalid_peer_token_sha256"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": "a" * 64, "label": "   "}}}, "invalid_peer_label"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": "a" * 64, "label": "bad\nline"}}}, "invalid_peer_label"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": "a" * 64, "label": "bad\u0085line"}}}, "invalid_peer_label"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": "a" * 64, "label": "bad\u2028line"}}}, "invalid_peer_label"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": "a" * 64, "label": "bad\u2029line"}}}, "invalid_peer_label"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": "a" * 64, "label": "bad[label"}}}, "invalid_peer_label"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": "a" * 64, "label": "bad]label"}}}, "invalid_peer_label"),
            ({**self.base_cfg, "peers": {f"p{i}": {"token_sha256": f"{i:064x}"} for i in range(17)}}, "too_many_peers"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": self.base_cfg["muse_token_sha256"]}}},
             "bridge_credentials_must_be_distinct"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": self.base_cfg["grok_send_token_sha256"]}}},
             "bridge_credentials_must_be_distinct"),
            ({**self.base_cfg, "peers": {"codex": {"token_sha256": hashlib.sha256(self.dot_key.encode()).hexdigest()}}},
             "bridge_credentials_must_be_distinct"),
            ({**self.base_cfg, "peers": {
                "codex": {"token_sha256": "1" * 64, "enabled": False},
                "claude": {"token_sha256": "1" * 64, "enabled": True},
            }}, "bridge_credentials_must_be_distinct"),
        ]
        for idx, (payload, expected) in enumerate(bad_cases):
            with self.subTest(case=expected, idx=idx):
                with self.assertRaisesRegex(ValueError, expected):
                    load_server_config(self._write_cfg(f"bad_{idx}.json", payload))

    def test_load_peer_config_validation(self):
        good = self._write_cfg("peer.json", {
            "base": "https://bridge.example.com/",
            "token": self.codex_tok,
            "peer": "codex",
        })
        loaded = mcp_server.load_peer_config(good)
        self.assertEqual(loaded, {"base": "https://bridge.example.com", "token": self.codex_tok, "peer": "codex"})

        bad_perm = self._write_cfg("perm.json", {"base": "https://bridge.example.com", "token": self.codex_tok}, mode=0o644)
        with self.assertRaisesRegex(ValueError, "config_permissions_must_be_0600"):
            mcp_server.load_peer_config(bad_perm)

        for idx, (payload, expected) in enumerate((
            ({"base": "http://bridge.example.com", "token": self.codex_tok}, "https_required"),
            ({"base": "https://bridge.example.com/sub", "token": self.codex_tok}, "base_must_be_an_origin"),
            ({"base": "https://bridge.example.com", "token": "bad token"}, "invalid_token"),
            ({"base": "https://bridge.example.com", "token": "bad\x00tok"}, "invalid_token"),
            ({"base": "https://bridge.example.com", "token": "bad\ttok"}, "invalid_token"),
            ({"base": "https://bridge.example.com", "token": "bad\x7ftok"}, "invalid_token"),
            ({"base": "https://bridge.example.com", "token": self.codex_tok, "peer": "muse"}, "invalid_peer_name"),
            ({"base": "https://bridge.example.com", "token": self.codex_tok, "extra": 1}, "invalid_config"),
        )):
            with self.assertRaisesRegex(ValueError, expected):
                mcp_server.load_peer_config(self._write_cfg(f"pbad_{idx}.json", payload))

        # Router._normalize_peers also enforces label control/bracket rules directly.
        ledger = Ledger(self.dir / "r_label.sqlite3", "c", "b")
        for bad_label in ("bad\u0085", "bad\u2028", "bad\u2029", "bad[", "bad]", "   "):
            with self.assertRaisesRegex(ValueError, "invalid_peer_label"):
                Router(self.dir / "r_label.sqlite3.routes", ledger, lambda: None,
                       peers={"codex": {"label": bad_label}})


class _BridgeFixtureMixin:
    muse_token = "m" * 48
    grok_token = "g" * 48
    mcp_key = "d" * 48
    codex_token = "c" * 48
    claude_token = "l" * 48
    antigravity_token = "a" * 48
    callback = "https://connectors.api.openai.com/events"

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.timestamp = 1_760_000_000.0
        self.sent_dot = []
        self.sent_muse = []
        self.sent_grok_cli = []
        self.grok_cli_thread = []
        self.configuration = {
            "chat": "muse-side-chat",
            "bot": "grok-bot",
            "public_base": "https://bridge.example.com",
            "webhook_url": "https://grok.example.com/wake",
            "webhook_key": "fixture-webhook-key",
            "muse_token_sha256": hashlib.sha256(self.muse_token.encode()).hexdigest(),
            "grok_send_token_sha256": hashlib.sha256(self.grok_token.encode()).hexdigest(),
            "dot_mcp_key": self.mcp_key,
            "peers": {
                "codex": {"token_sha256": hashlib.sha256(self.codex_token.encode()).hexdigest(), "label": "Codex"},
                "claude": {"token_sha256": hashlib.sha256(self.claude_token.encode()).hexdigest(), "label": "Claude Code"},
                "antigravity": {
                    "token_sha256": hashlib.sha256(self.antigravity_token.encode()).hexdigest(),
                    "label": "Antigravity",
                    "enabled": False,
                },
            },
        }
        self.open_bridge()

    def now(self):
        return self.timestamp

    def open_bridge(self, *, peers=None, muse_enabled=True, grok_cli_enabled=True, with_files=True):
        cfg = dict(self.configuration)
        if peers is not None:
            cfg["peers"] = peers
        active_peers = active_peers_from_config(cfg)
        binding = (cfg["chat"], cfg["bot"], hashlib.sha256(self.mcp_key.encode("ascii")).hexdigest())
        self.ledger = Ledger(self.directory / "legacy.sqlite3", cfg["chat"], cfg["bot"], now=self.now)
        self.ledger.recover()
        self.file_store = None
        if with_files:
            self.file_store = FileStore(
                self.directory / "files.sqlite3",
                binding=binding,
                now=self.now,
                extra_agents=tuple(active_peers),
            )
        self.bridge = Bridge(cfg, self.ledger, peers=active_peers, file_store=self.file_store)
        self.router = Router(
            self.directory / "routes.sqlite3",
            self.ledger,
            self.bridge.notify,
            now=self.now,
            binding=binding,
            wait_slots=self.bridge.routed_waiters,
            muse_enabled=muse_enabled,
            muse_session_id="muse-session-1" if muse_enabled else None,
            grok_cli_enabled=grok_cli_enabled,
            grok_cli_target="grok-bot-uuid" if grok_cli_enabled else None,
            file_store=self.file_store,
            peers={pid: {"label": info["label"]} for pid, info in active_peers.items()},
        )
        self.dot = DotAdapter(
            self.router,
            self.directory / "dot.sqlite3",
            self.mcp_key,
            deliver=self._deliver_dot,
            file_store=self.file_store,
            now=self.now,
        )
        self.muse = None
        if muse_enabled:
            self.muse = MuseAdapter(
                self.router,
                "muse-session-1",
                deliver=self._deliver_muse,
                probe=lambda _sock: {"connected": True, "muse_name": "月薪", "error": None},
                file_store=self.file_store,
                now=self.now,
            )
        self.grok_cli = None
        if grok_cli_enabled:
            self.grok_cli = GrokCliAdapter(
                self.router,
                "grok-bot-uuid",
                deliver=self._deliver_grok_cli,
                reconcile=self._reconcile_grok_cli,
                probe=lambda _cmd, _tgt: {"connected": True, "bot_id": "grok-bot-uuid", "bot_name": "Grok", "error": None},
                now=self.now,
            )
        self.bridge.router = self.router
        self.bridge.dot = self.dot
        self.bridge.muse = self.muse
        self.bridge.grok_cli = self.grok_cli
        with patch("gb_muse.server.ThreadingHTTPServer", MemoryServer):
            self.server = make_server(self.bridge, 0)

    def _deliver_dot(self, url, _secret, subscription_id, event_id, body):
        if body.get("type") == "verification":
            return 200, {"challenge": body["challenge"]}
        self.sent_dot.append((url, subscription_id, event_id, body))
        return 204, None

    def _deliver_muse(self, _sock, session_id, message, image=None):
        msg_id = f"m_{len(self.sent_muse) + 1}"
        self.sent_muse.append({"session_id": session_id, "message": message, "image": image, "message_id": msg_id})
        return "accepted", msg_id, None

    def _deliver_grok_cli(self, _cmd, target, message):
        msg_id = f"g_{len(self.sent_grok_cli) + 1}"
        self.sent_grok_cli.append({"target": target, "message": message, "message_id": msg_id})
        self.grok_cli_thread.append({"id": msg_id, "content": message})
        return "accepted", msg_id, None

    def _reconcile_grok_cli(self, _cmd, _target, expected_header):
        for entry in reversed(self.grok_cli_thread):
            if _matches_expected_header(entry["content"], expected_header):
                return "found", entry["id"], None
        return "not_found", None, None

    def subscribe_dot(self):
        for event_name in ("bridge.request.created", "bridge.request.answered"):
            resp = self.dot.rpc({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "events/subscribe",
                "params": {
                    "name": event_name,
                    "arguments": {},
                    "delivery": {
                        "mode": "webhook",
                        "url": self.callback,
                        "secret": "whsec_" + base64.b64encode(b"s" * 32).decode("ascii"),
                    },
                },
            })
            self.assertIn("result", resp)

    def http(self, method, path, body=None, *, role=None, headers=None):
        auth_headers = {}
        if role == "muse":
            auth_headers = {"Authorization": "Bearer " + self.muse_token, "X-Bridge-Chat": self.configuration["chat"]}
        elif role == "grok":
            auth_headers = {"Authorization": "Bearer " + self.grok_token}
        elif role == "codex":
            auth_headers = {"Authorization": "Bearer " + self.codex_token}
        elif role == "claude":
            auth_headers = {"Authorization": "Bearer " + self.claude_token}
        elif role == "antigravity":
            auth_headers = {"Authorization": "Bearer " + self.antigravity_token}
        return self.server.request(method, path, {**auth_headers, **(headers or {})}, body)


class PeerRoutingAndEndpointsTests(_BridgeFixtureMixin, unittest.TestCase):
    def test_existing_db_upgrade_with_and_without_peers_keeps_binding(self):
        # Start cleanly with NO peers, then reopen with peers, then add/remove peers.
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        binding = ("c", "b", hashlib.sha256(self.mcp_key.encode()).hexdigest())
        ledger = Ledger(d / "legacy.sqlite3", "c", "b", now=self.now)
        fs1 = FileStore(d / "files.sqlite3", binding=binding, now=self.now)
        r1 = Router(d / "routes.sqlite3", ledger, lambda: None, binding=binding, file_store=fs1, now=self.now)
        self.assertEqual(r1.allowed_targets("grok"), {"dot"})

        fs2 = FileStore(d / "files.sqlite3", binding=binding, now=self.now, extra_agents=("codex", "claude"))
        r2 = Router(d / "routes.sqlite3", ledger, lambda: None, binding=binding, file_store=fs2,
                    peers={"codex": {"label": "Codex"}, "claude": {"label": "Claude Code"}}, now=self.now)
        self.assertEqual(r2.allowed_targets("codex"), {"dot", "grok"})

        fs3 = FileStore(d / "files.sqlite3", binding=binding, now=self.now, extra_agents=())
        r3 = Router(d / "routes.sqlite3", ledger, lambda: None, binding=binding, file_store=fs3, peers=None, now=self.now)
        self.assertEqual(r3.allowed_targets("codex"), set())

    def test_auth_isolation_health_and_agents_endpoint(self):
        # Disabled peer is rejected with 401.
        st, err = self.http("GET", "/v2/agents", role="antigravity")
        self.assertEqual((st, err["error"]), (401, "unauthorized"))

        # X-Bridge-Chat must never fall back to peer auth.
        st, err = self.http("GET", "/v2/agents", headers={
            "Authorization": "Bearer " + self.codex_token,
            "X-Bridge-Chat": self.configuration["chat"],
        })
        self.assertEqual((st, err["error"]), (401, "unauthorized"))

        # Peer cannot access /v1/*.
        st, err = self.http("POST", "/v1/muse/lookup", {"request_id": identifier()}, role="codex")
        self.assertEqual((st, err["error"]), (401, "unauthorized"))

        # /v2/agents and /v2/health?view=agents update peer last_seen and report builtin targets.
        st, agents = self.http("GET", "/v2/agents", role="codex")
        self.assertEqual(st, 200)
        self.assertEqual(agents["self"], {"id": "codex", "label": "Codex", "type": "peer"})
        by_id = {a["id"]: a for a in agents["agents"]}
        self.assertTrue(by_id["muse"]["reachable"])
        self.assertEqual(by_id["muse"]["mode"], "muse_gadget")
        self.assertEqual(by_id["grok"]["mode"], "grok_cli")
        self.assertEqual(by_id["dot"]["mode"], "mcp_events")
        self.assertTrue(agents["files"]["enabled"])

        st_q, agents_q = self.http("GET", "/v2/health?view=agents", role="codex")
        self.assertEqual(st_q, 200)
        self.assertEqual(agents_q, agents)

        # /v2/health includes peers when configured for builtin callers and hides peers from peer callers.
        st, health = self.http("GET", "/v2/health", role="muse")
        self.assertEqual(st, 200)
        self.assertIn("peers", health)
        self.assertIsNotNone(health["peers"]["codex"]["last_seen"])
        self.assertIsNone(health["peers"]["claude"]["last_seen"])

        st, grok_health = self.http("GET", "/v2/health", role="grok")
        self.assertEqual(st, 200)
        self.assertIn("peers", grok_health)

        st, peer_health = self.http("GET", "/v2/health", role="codex")
        self.assertEqual(st, 200)
        self.assertNotIn("peers", peer_health)

        self.open_bridge(peers={})
        st, health_plain = self.http("GET", "/v2/health", role="muse")
        self.assertEqual(st, 200)
        self.assertNotIn("peers", health_plain)

    def test_outbound_only_direction_enforcement_and_dot_schemas(self):
        # Builtin agents and other peers CANNOT initiate new requests targeting any peer.
        for caller, target in (
            ("muse", "codex"),
            ("grok", "codex"),
            ("codex", "claude"),
            ("codex", "codex"),
            ("codex", "antigravity"),
        ):
            st, err = self.http("POST", "/v2/requests", {
                "request_id": identifier(), "to": target, "text": "hello"
            }, role=caller)
            self.assertEqual((st, err["error"]), (403, "route_not_allowed"), (caller, target))

        # Dot cannot initiate requests to codex either; send_request schema stays grok/muse only.
        tools = {t["name"]: t for t in self.dot.rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
        self.assertEqual(tools["send_request"]["inputSchema"]["properties"]["to"], {"enum": ["grok", "muse"]})
        dot_send = self.dot.rpc({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "send_request", "arguments": {"to": "codex", "request_id": identifier(), "text": "hi"}},
        })["result"]
        self.assertTrue(dot_send["isError"])
        self.assertEqual(dot_send["structuredContent"]["error"], "route_not_allowed")

        # Dot events/list adds enabled peers only to bridge.request.created source enum.
        events = {e["name"]: e for e in self.dot.rpc({"jsonrpc": "2.0", "id": 3, "method": "events/list"})["result"]["events"]}
        self.assertEqual(
            events["bridge.request.created"]["payloadSchema"]["properties"]["source"],
            {"enum": ["muse", "grok", "claude", "codex"]},
        )
        self.assertEqual(
            events["bridge.request.answered"]["payloadSchema"]["properties"]["target"],
            {"enum": ["grok", "muse"]},
        )

    def test_peer_to_muse_grok_and_dot_round_trips_and_followups(self):
        self.subscribe_dot()

        # 1. codex -> muse (with attachment), Muse replies, codex follows up.
        file_meta = self.file_store.save_direct("codex", b"hello file", 10, filename="note.txt")
        req_muse = identifier()
        st, res = self.http("POST", "/v2/requests", {
            "request_id": req_muse, "to": "muse", "text": "请评估方案", "attachments": [file_meta["file_id"]],
        }, role="codex")
        self.assertEqual((st, res["state"]), (200, "queued"))
        self.assertTrue(self.muse.dispatch())
        self.assertIn("[来源：Codex]", self.sent_muse[-1]["message"])
        self.assertIn(f"--to codex --reply-to {req_muse}", self.sent_muse[-1]["message"])

        # Wrong --to returns 409 reply_target_mismatch.
        st, mismatch = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "grok", "reply_to": req_muse, "text": "wrong target"
        }, role="muse")
        self.assertEqual((st, mismatch["error"]), (409, "reply_target_mismatch"))

        reply_file = self.file_store.save_direct("muse", b"muse ok", 7, filename="ok.txt")
        st, saved = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "codex", "reply_to": req_muse,
            "text": "Muse 已确认", "attachments": [reply_file["file_id"]],
        }, role="muse")
        self.assertEqual((st, saved["state"]), (200, "reply_saved"))
        st, got = self.http("GET", f"/v2/requests/{req_muse}?wait=0", role="codex")
        self.assertEqual((st, got["state"], got["reply"]), (200, "answered", "Muse 已确认"))
        self.assertEqual(got["attachments"][0]["file_id"], reply_file["file_id"])

        # 2. codex -> grok (Grok CLI mode, including header_line reconciliation check).
        req_grok = identifier()
        st, _ = self.http("POST", "/v2/requests", {
            "request_id": req_grok, "to": "grok", "text": "请检查接口"
        }, role="codex")
        self.assertEqual(st, 200)
        self.assertTrue(self.grok_cli.dispatch())
        self.assertIn("[来源：Codex]", self.sent_grok_cli[-1]["message"])
        # Verify GrokCliAdapter thread reconciliation recognizes peer header.
        from gb_muse.grok_cli_adapter import header_line
        expected_hdr = header_line({"source": "codex", "request_id": req_grok, "kind": "request"},
                                   source_labels=self.router.peer_labels)
        found_state, found_id, _ = self._reconcile_grok_cli("gbot", "grok-bot-uuid", expected_hdr)
        self.assertEqual((found_state, found_id), ("found", self.sent_grok_cli[-1]["message_id"]))

        st, _ = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "codex", "reply_to": req_grok, "text": "Grok 已通过"
        }, role="grok")
        self.assertEqual(st, 200)
        st, got_grok = self.http("GET", f"/v2/requests/{req_grok}?wait=0", role="codex")
        self.assertEqual((st, got_grok["state"], got_grok["reply"]), (200, "answered", "Grok 已通过"))

        # 3. codex -> dot (including late reply past reply_seconds after delivered).
        req_dot = identifier()
        st, _ = self.http("POST", "/v2/requests", {
            "request_id": req_dot, "to": "dot", "text": "请审查设计"
        }, role="codex")
        self.assertEqual(st, 200)
        self.assertTrue(self.dot.dispatch())
        ev = self.sent_dot[-1][3]["data"]
        self.assertEqual(ev["source"], "codex")
        self.timestamp += 700.0
        self.router.maintenance()
        st, still_delivered = self.http("GET", f"/v2/requests/{req_dot}?wait=0", role="codex")
        self.assertEqual(still_delivered["state"], "delivered")
        late_reply = self.dot.rpc({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "submit_reply",
                "arguments": {"request_id": req_dot, "reply_token": ev["reply_token"], "reply": "Dot 晚到答复"},
            },
        })["result"]
        self.assertFalse(late_reply["isError"])
        st, got_dot = self.http("GET", f"/v2/requests/{req_dot}?wait=0", role="codex")
        self.assertEqual((st, got_dot["state"], got_dot["reply"]), (200, "answered", "Dot 晚到答复"))

        # 4. In-flight request from a just-disabled peer can still receive Muse's reply.
        req_inflight = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_inflight, "to": "muse", "text": "在途请求"}, role="claude")
        self.assertTrue(self.muse.dispatch())
        self.open_bridge(peers={
            "codex": self.configuration["peers"]["codex"],
            "claude": {**self.configuration["peers"]["claude"], "enabled": False},
        })
        st, saved_inflight = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "claude", "reply_to": req_inflight, "text": "仍可回传"
        }, role="muse")
        self.assertEqual((st, saved_inflight["state"]), (200, "reply_saved"))

        # 5. Degraded modes: muse_gadget=False rejects peer->muse; grok_cli=False lets legacy helper pull & answer.
        self.open_bridge(muse_enabled=False, grok_cli_enabled=False)
        st, err = self.http("POST", "/v2/requests", {"request_id": identifier(), "to": "muse", "text": "hi"}, role="codex")
        self.assertEqual((st, err["error"]), (403, "route_not_allowed"))
        req_legacy = identifier()
        st, _ = self.http("POST", "/v2/requests", {"request_id": req_legacy, "to": "grok", "text": "legacy ask"}, role="codex")
        self.assertEqual(st, 200)
        self.assertTrue(self.router.dispatch_grok())
        run = self.ledger.next_wake()
        self.ledger.wake_outcome(run["id"], "accepted")
        helper_owner = identifier()
        pulled = self.bridge.pull_helper(run["id"], run["secret"], helper_owner, {"pull_id": identifier(), "limit": 4})
        self.assertEqual(pulled["state"], "ready")
        self.assertEqual(pulled["messages"][0]["source"], "codex")
        self.ledger.answer(run["id"], run["secret"], helper_owner, identifier(), pulled["messages"][0]["request_id"],
                           "answer", "Legacy Grok 答复", None)
        st, got_legacy = self.http("GET", f"/v2/requests/{req_legacy}?wait=0", role="codex")
        self.assertEqual((st, got_legacy["state"], got_legacy["reply"]), (200, "answered", "Legacy Grok 答复"))

    def test_list_requests_filtering_isolation_and_push_mutual_exclusion(self):
        self.subscribe_dot()
        long_text = "A" * 600
        r1 = identifier()
        r2 = identifier()
        r3 = identifier()
        self.http("POST", "/v2/requests", {"request_id": r1, "to": "dot", "text": long_text}, role="codex")
        self.timestamp += 1
        self.http("POST", "/v2/requests", {"request_id": r2, "to": "grok", "text": "second"}, role="codex")
        self.timestamp += 1
        self.http("POST", "/v2/requests", {"request_id": r3, "to": "dot", "text": "claude only"}, role="claude")

        self.assertTrue(self.dot.dispatch())
        ev = self.sent_dot[-1][3]["data"]
        self.dot.rpc({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "submit_reply", "arguments": {
                "request_id": r1, "reply_token": ev["reply_token"], "reply": "B" * 600,
            }},
        })

        # Caller isolation & preview truncation & pagination.
        st, codex_all = self.http("GET", "/v2/requests?limit=1", role="codex")
        self.assertEqual(st, 200)
        self.assertTrue(codex_all["has_more"])
        self.assertEqual([item["request_id"] for item in codex_all["requests"]], [r2])

        st, codex_ans = self.http("GET", "/v2/requests?state=answered&to=dot", role="codex")
        self.assertEqual(st, 200)
        self.assertFalse(codex_ans["has_more"])
        self.assertEqual(len(codex_ans["requests"]), 1)
        item = codex_ans["requests"][0]
        self.assertTrue(item["text_truncated"])
        self.assertEqual(len(item["text_preview"]), 500)
        self.assertTrue(item["reply_truncated"])
        self.assertEqual(len(item["reply_preview"]), 500)

        st, claude_all = self.http("GET", "/v2/requests", role="claude")
        self.assertEqual([x["request_id"] for x in claude_all["requests"]], [r3])

        # Invalid query parameters are rejected.
        for bad_q in ("?foo=1", "?state=bad", "?to=codex", "?limit=0", "?limit=51", "?limit=1&limit=2"):
            st, err = self.http("GET", "/v2/requests" + bad_q, role="codex")
            self.assertEqual((st, err["error"]), (400, "invalid_query"), bad_q)

        # Strict push mutual exclusion: Muse Gadget & Grok CLI active replies must NOT expose reply_preview in /v2/requests.
        m_req = identifier()
        self.http("POST", "/v2/requests", {"request_id": m_req, "to": "dot", "text": "from muse"}, role="muse")
        while self.dot.dispatch():
            pass
        m_ev = next(item[3]["data"] for item in self.sent_dot if item[3]["data"]["request_id"] == m_req)
        m_att = self.file_store.save_direct("dot", b"secret-reply", 12, filename="r.txt")
        reply_resp = self.dot.rpc({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "submit_reply", "arguments": {
                "request_id": m_req, "reply_token": m_ev["reply_token"], "reply": "hidden muse reply",
                "attachments": [m_att["file_id"]],
            }},
        })["result"]
        self.assertFalse(reply_resp["isError"])
        st, muse_list = self.http("GET", "/v2/requests?state=answered", role="muse")
        self.assertEqual(st, 200)
        m_item = muse_list["requests"][0]
        self.assertEqual(m_item["delivery"], "muse_gadget")
        self.assertNotIn("reply_preview", m_item)
        self.assertFalse(m_item["has_reply_attachments"])

    def test_file_ownership_for_peers(self):
        meta = self.file_store.save_direct("codex", b"codex data", 10, filename="c.txt")
        st, listed = self.http("GET", "/v2/files", role="claude")
        self.assertEqual(st, 200)
        self.assertEqual(listed["files"][0]["file_id"], meta["file_id"])

        # Claude cannot delete codex's file.
        st, err = self.http("DELETE", f"/v2/files/{meta['file_id']}", role="claude")
        self.assertEqual((st, err["error"]), (403, "file_forbidden"))

        # Codex can delete its own file.
        st, deleted = self.http("DELETE", f"/v2/files/{meta['file_id']}", role="codex")
        self.assertEqual((st, deleted["state"]), (200, "deleted"))

    def test_peer_same_direction_followups_forged_reply_to_and_disabled_peer_inflight(self):
        self.subscribe_dot()

        # 1. Peer same-direction reply_to follow-ups to muse, grok, and dot (with Dot previous context).
        req_muse = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_muse, "to": "muse", "text": "M1"}, role="codex")
        self.assertTrue(self.muse.dispatch())
        self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "codex", "reply_to": req_muse, "text": "M1 reply",
        }, role="muse")
        fu_muse = identifier()
        st, _ = self.http("POST", "/v2/requests", {
            "request_id": fu_muse, "to": "muse", "reply_to": req_muse, "text": "M2 follow-up",
        }, role="codex")
        self.assertEqual(st, 200)
        self.assertTrue(self.muse.dispatch())
        self.assertIn(f"[关联原请求：{req_muse}]", self.sent_muse[-1]["message"])

        req_grok = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_grok, "to": "grok", "text": "G1"}, role="codex")
        self.assertTrue(self.grok_cli.dispatch())
        self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "codex", "reply_to": req_grok, "text": "G1 reply",
        }, role="grok")
        fu_grok = identifier()
        st, _ = self.http("POST", "/v2/requests", {
            "request_id": fu_grok, "to": "grok", "reply_to": req_grok, "text": "G2 follow-up",
        }, role="codex")
        self.assertEqual(st, 200)
        self.assertTrue(self.grok_cli.dispatch())
        self.assertIn(f"[关联原请求：{req_grok}]", self.sent_grok_cli[-1]["message"])

        req_dot = identifier()
        self.http("POST", "/v2/requests", {"request_id": req_dot, "to": "dot", "text": "D1"}, role="codex")
        self.assertTrue(self.dot.dispatch())
        ev1 = self.sent_dot[-1][3]["data"]
        self.dot.rpc({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "submit_reply", "arguments": {
                "request_id": req_dot, "reply_token": ev1["reply_token"], "reply": "D1 reply",
            }},
        })
        fu_dot = identifier()
        st, _ = self.http("POST", "/v2/requests", {
            "request_id": fu_dot, "to": "dot", "reply_to": req_dot, "text": "D2 follow-up",
        }, role="codex")
        self.assertEqual(st, 200)
        self.assertTrue(self.dot.dispatch())
        ev2 = self.sent_dot[-1][3]["data"]
        self.assertEqual(ev2["reply_to"], req_dot)
        self.assertEqual(ev2["previous"], {"text": "D1", "reply": "D1 reply"})

        # Cross-peer forged reply_to and wrong-target reply_to return 404 unknown_reply_to.
        st, forged = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "dot", "reply_to": req_dot, "text": "forged",
        }, role="claude")
        self.assertEqual((st, forged["error"]), (404, "unknown_reply_to"))
        st, wrong_tgt = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "muse", "reply_to": req_dot, "text": "wrong target",
        }, role="codex")
        self.assertEqual((st, wrong_tgt["error"]), (404, "unknown_reply_to"))

        # 2. Disabled peer in-flight reply from grok (CLI) and late reply from dot still succeed.
        in_grok = identifier()
        in_dot = identifier()
        self.http("POST", "/v2/requests", {"request_id": in_grok, "to": "grok", "text": "claude->grok"}, role="claude")
        self.http("POST", "/v2/requests", {"request_id": in_dot, "to": "dot", "text": "claude->dot"}, role="claude")
        self.assertTrue(self.grok_cli.dispatch())
        self.assertTrue(self.dot.dispatch())
        in_dot_ev = self.sent_dot[-1][3]["data"]
        self.open_bridge(peers={
            "codex": self.configuration["peers"]["codex"],
            "claude": {**self.configuration["peers"]["claude"], "enabled": False},
        })
        st, g_saved = self.http("POST", "/v2/requests", {
            "request_id": identifier(), "to": "claude", "reply_to": in_grok, "text": "grok reply after disable",
        }, role="grok")
        self.assertEqual((st, g_saved["state"]), (200, "reply_saved"))

        self.timestamp += 700.0
        self.router.maintenance()
        d_saved = self.dot.rpc({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "submit_reply", "arguments": {
                "request_id": in_dot, "reply_token": in_dot_ev["reply_token"], "reply": "dot late reply after disable",
            }},
        })["result"]
        self.assertFalse(d_saved["isError"])
        self.assertEqual(d_saved["structuredContent"]["state"], "answered")
        self.assertEqual(self.router.result("claude", in_dot, 0)["reply"], "dot late reply after disable")

        # 3. Delivered peer -> dot does not consume queue_limit.
        self.router.queue_limit = 2
        for idx in range(3):
            rid = identifier()
            st, _ = self.http("POST", "/v2/requests", {
                "request_id": rid, "to": "dot", "text": f"no-cap-{idx}",
            }, role="codex")
            self.assertEqual(st, 200)
            self.assertTrue(self.dot.dispatch())
        extra_rid = identifier()
        st, _ = self.http("POST", "/v2/requests", {
            "request_id": extra_rid, "to": "dot", "text": "still-allowed",
        }, role="codex")
        self.assertEqual(st, 200)

    def test_grok_cli_reconcile_real_path_after_rename_and_disable(self):
        def deliver_unknown(_cmd, target, message):
            msg_id = f"g_unk_{len(self.grok_cli_thread) + 1}"
            self.sent_grok_cli.append({"target": target, "message": message, "message_id": msg_id})
            self.grok_cli_thread.append({"id": msg_id, "content": message})
            return "unknown", None, "timeout"

        self.grok_cli.deliver = deliver_unknown

        # Case A: normal unknown -> reconcile_one() -> delivered
        req1 = identifier()
        self.http("POST", "/v2/requests", {"request_id": req1, "to": "grok", "text": "reconcile-a"}, role="codex")
        self.assertTrue(self.grok_cli.dispatch_one())
        self.assertEqual(self.http("GET", f"/v2/requests/{req1}?wait=0", role="codex")[1]["state"], "queued")
        self.timestamp += 6.0
        self.assertTrue(self.grok_cli.reconcile_one())
        self.assertEqual(self.http("GET", f"/v2/requests/{req1}?wait=0", role="codex")[1]["state"], "delivered")

        # Case B: rename peer label while delivery is uncertain
        req2 = identifier()
        self.http("POST", "/v2/requests", {"request_id": req2, "to": "grok", "text": "reconcile-b"}, role="codex")
        self.assertTrue(self.grok_cli.dispatch_one())
        self.open_bridge(peers={
            "codex": {**self.configuration["peers"]["codex"], "label": "Codex Renamed"},
            "claude": self.configuration["peers"]["claude"],
        })
        self.grok_cli.deliver = deliver_unknown
        self.timestamp += 6.0
        self.assertTrue(self.grok_cli.reconcile_one())
        self.assertEqual(self.http("GET", f"/v2/requests/{req2}?wait=0", role="codex")[1]["state"], "delivered")

        # Case C: disable peer while delivery is uncertain
        req3 = identifier()
        self.http("POST", "/v2/requests", {"request_id": req3, "to": "grok", "text": "reconcile-c"}, role="codex")
        self.assertTrue(self.grok_cli.dispatch_one())
        self.open_bridge(peers={
            "codex": {**self.configuration["peers"]["codex"], "enabled": False},
            "claude": self.configuration["peers"]["claude"],
        })
        self.timestamp += 6.0
        self.assertTrue(self.grok_cli.reconcile_one())
        row = self.router.result("codex", req3, 0)
        self.assertEqual(row["state"], "delivered")

        # Quoted non-first-line headers and Muse<->Dot cross-matches must still be rejected.
        hdr_codex = header_line({"source": "codex", "request_id": req1, "kind": "request"},
                                source_labels={"codex": "Codex"})
        hdr_muse = header_line({"source": "muse", "request_id": req1, "kind": "request"})
        hdr_dot = header_line({"source": "dot", "request_id": req1, "kind": "request"})
        self.assertFalse(_matches_expected_header(f"quoted:\n{hdr_codex}", hdr_codex))
        self.assertFalse(_matches_expected_header(hdr_muse, hdr_dot))
        self.assertFalse(_matches_expected_header(hdr_muse, hdr_codex))

    def test_list_requests_grok_cli_push_filters_and_index_migration(self):
        self.subscribe_dot()

        # Verify route_source_created is added on pre-existing DBs lacking the index.
        with sqlite3.connect(self.directory / "routes.sqlite3") as conn:
            conn.execute("DROP INDEX IF EXISTS route_source_created")
        self.open_bridge()
        with sqlite3.connect(self.directory / "routes.sqlite3") as conn:
            indexes = {row[1] for row in conn.execute("PRAGMA index_list(route_requests)")}
        self.assertIn("route_source_created", indexes)

        # grok -> dot active reply push hides reply_preview/kind/has_reply_attachments.
        self.subscribe_dot()
        g_req = identifier()
        self.http("POST", "/v2/requests", {"request_id": g_req, "to": "dot", "text": "from grok"}, role="grok")
        self.assertTrue(self.dot.dispatch())
        ev = self.sent_dot[-1][3]["data"]
        r_att = self.file_store.save_direct("dot", b"grok-reply-att", 14, filename="gr.txt")
        self.dot.rpc({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "submit_reply", "arguments": {
                "request_id": g_req, "reply_token": ev["reply_token"],
                "reply": "secret grok reply", "attachments": [r_att["file_id"]],
            }},
        })
        st, g_list = self.http("GET", "/v2/requests?state=answered", role="grok")
        self.assertEqual(st, 200)
        g_item = g_list["requests"][0]
        self.assertEqual(g_item["delivery"], "grok_cli")
        self.assertEqual(g_item["grok_delivery"], "queued")
        self.assertNotIn("reply_preview", g_item)
        self.assertNotIn("kind", g_item)
        self.assertFalse(g_item["has_reply_attachments"])

        # Failed grok_cli reply push restores fallback readability in list_requests.
        self.grok_cli.deliver = lambda _c, _t, _m: ("failed", None, "cli_down")
        self.assertTrue(self.grok_cli.dispatch_one())
        st, g_fallback = self.http("GET", "/v2/requests?state=answered", role="grok")
        self.assertEqual(st, 200)
        fb_item = g_fallback["requests"][0]
        self.assertEqual(fb_item["grok_delivery"], "failed")
        self.assertEqual(fb_item["reply_preview"], "secret grok reply")
        self.assertEqual(fb_item["kind"], "answer")
        self.assertTrue(fb_item["has_reply_attachments"])

        # state=pending and state=failed filters.
        p_req = identifier()
        f_req = identifier()
        self.http("POST", "/v2/requests", {"request_id": f_req, "to": "dot", "text": "will expire"}, role="codex")
        self.timestamp += 700.0
        self.router.maintenance()
        self.http("POST", "/v2/requests", {"request_id": p_req, "to": "dot", "text": "still pending"}, role="codex")

        st, pend = self.http("GET", "/v2/requests?state=pending", role="codex")
        self.assertEqual(st, 200)
        self.assertEqual([x["request_id"] for x in pend["requests"]], [p_req])

        st, failed = self.http("GET", "/v2/requests?state=failed", role="codex")
        self.assertEqual(st, 200)
        self.assertEqual([x["request_id"] for x in failed["requests"]], [f_req])


class ClientAndDashboardTests(unittest.TestCase):
    def test_client_allows_peer_targets_and_blocks_self_and_invalid_slugs(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        journal = client.Journal(d / "client.sqlite3")
        muse_cfg = {"base": "https://bridge.example.com", "chat": "c", "token": "m" * 48}
        grok_cfg = {"base": "https://bridge.example.com", "token": "g" * 48}

        with patch.object(client, "request_json", return_value={
            "request_id": "a" * 32, "state": "queued", "delivery": "muse_gadget"
        }) as req, patch.object(client, "emit"):
            with patch.object(client.secrets, "token_hex", return_value="a" * 32):
                code = client.perform("muse", "ask", SimpleNamespace(
                    to="codex", text="hi", reply_to="b" * 32, timeout=None, file=[], file_id=[]
                ), muse_cfg, journal)
            self.assertEqual(code, 0)
            self.assertEqual(req.call_args.args[2]["to"], "codex")

        with patch.object(client, "request_json", return_value={
            "request_id": "c" * 32, "state": "queued", "delivery": "grok_cli"
        }) as req, patch.object(client, "emit"):
            with patch.object(client.secrets, "token_hex", return_value="c" * 32):
                code = client.perform("grok", "ask", SimpleNamespace(
                    to="antigravity", text="hi", reply_to=None, timeout=None, file=[], file_id=[]
                ), grok_cfg, journal)
            self.assertEqual(code, 0)
            self.assertEqual(req.call_args.args[2]["to"], "antigravity")

        for role, cfg, bad_to in (("muse", muse_cfg, "muse"), ("grok", grok_cfg, "grok"), ("muse", muse_cfg, "BadUpper")):
            with self.assertRaisesRegex(ValueError, "invalid_routed_destination"):
                client.perform(role, "ask", SimpleNamespace(
                    to=bad_to, text="hi", reply_to=None, timeout=None, file=[], file_id=[]
                ), cfg, journal)

        # route_not_allowed message keeps "Muse Gadget" keyword.
        with patch.object(client, "request_json", side_effect=client.APIError("route_not_allowed", 403, bridge_response=True)), \
                patch.object(client, "emit") as emit:
            self.assertEqual(client.perform("grok", "ask", SimpleNamespace(
                to="muse", text="hi", reply_to=None, timeout=None, file=[], file_id=[]
            ), grok_cfg, journal), 1)
        self.assertIn("Muse Gadget", emit.call_args.args[0]["message"])

    def test_dashboard_annotate_dot_history_preserves_peer_source(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        db_path = d / "bridge.sqlite3"
        ledger = Ledger(db_path, "c", "b")
        binding = ("c", "b", "0" * 64)
        router = Router(d / "bridge.sqlite3.routes", ledger, lambda: None, binding=binding,
                        peers={"codex": {"label": "Codex"}})
        req_id = identifier()
        router.submit("codex", "grok", req_id, "legacy ask")
        router.dispatch_grok()
        with sqlite3.connect(db_path) as conn:
            grok_id = ledger.next_wake()["request_id"]
        history = [{"id": grok_id, "side": "muse", "source": "muse"}]
        with dashboard.open_ledger(db_path) as leg:
            dashboard.annotate_dot_history(db_path, leg, history)
        self.assertEqual(history[0]["source"], "codex")

    def test_mock_router_safety_builtin_label_protection_and_schema_immutability(self):
        # Schema immutability when event_schemas() is called with peer names.
        before = json.loads(json.dumps(dot_adapter.EVENT_SCHEMA))
        created, _ = dot_adapter.event_schemas(("codex", "claude"))
        self.assertEqual(dot_adapter.EVENT_SCHEMA, before)
        self.assertEqual(created["payloadSchema"]["properties"]["source"]["enum"], ["muse", "grok", "codex", "claude"])

        # Mock() router safety across DotAdapter, MuseAdapter, GrokCliAdapter.
        with TemporaryDirectory() as tmpdir:
            mock_router = Mock()
            dot = DotAdapter(mock_router, Path(tmpdir) / "dot.sqlite3", "d" * 48)
            events = dot.rpc({"jsonrpc": "2.0", "id": 1, "method": "events/list"})["result"]["events"]
            self.assertEqual(events[0]["payloadSchema"]["properties"]["source"], {"enum": ["muse", "grok"]})

            muse = MuseAdapter(mock_router, "sess-1")
            self.assertIsNone(muse._source_labels())
            grok = GrokCliAdapter(mock_router, "bot-1")
            self.assertIsNone(grok._source_labels())

        # Builtin labels cannot be overridden by source_labels in either adapter.
        hdr = header_line(
            {"source": "muse", "request_id": "a" * 32, "kind": "request"},
            source_labels={"muse": "Spoofed", "codex": "Codex"},
        )
        self.assertTrue(hdr.startswith("[来源：Muse]"))
        muse_msg = muse_format_message(
            {"source": "grok", "request_id": "b" * 32, "kind": "request", "text": "hi"},
            source_labels={"grok": "Spoofed", "dot": "Spoofed"},
        )
        self.assertTrue(muse_msg.startswith("[来源：Grok Bot]"))


class StdioMcpServerTests(_BridgeFixtureMixin, unittest.TestCase):
    def _make_mcp(self, *, expected_peer="codex", now_fn=None, sleep_fn=None):
        client_obj = mcp_server.BridgeClient(
            "https://bridge.example.com",
            self.codex_token,
            expected_peer=expected_peer,
            now=now_fn or (lambda: self.timestamp),
            sleep=sleep_fn or (lambda _s: None),
        )
        return mcp_server.StdioMcpServer(client_obj)

    def _run_stdio(self, server, lines):
        raw_in = BytesIO(b"".join(
            (line if isinstance(line, bytes) else (json.dumps(line, ensure_ascii=False) + "\n").encode("utf-8"))
            for line in lines
        ))
        raw_out = BytesIO()
        code = server.run(stdin=raw_in, stdout=raw_out)
        self.assertEqual(code, 0)
        return [json.loads(item) for item in raw_out.getvalue().decode("utf-8").splitlines() if item.strip()]

    def test_protocol_handshake_tools_list_without_network_and_malformed_frames(self):
        srv = self._make_mcp()
        with patch.object(mcp_server.urllib.request, "build_opener", side_effect=AssertionError("no network allowed")):
            responses = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                b"\n",
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 4, "method": "unknown/method"},
                [{"jsonrpc": "2.0", "id": 5, "method": "ping"}],
                [],
                b"{bad json\n",
                b'{"jsonrpc":"2.0","id":6,"method":"ping","pad":"' + b"x" * (mcp_server.MAX_STDIN_LINE + 16) + b'"}\n',
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                 "params": {"name": "get_result", "arguments": {"request_id": "a" * 32, "wait_seconds": True}}},
            ])

        by_id = {r["id"]: r for r in responses if isinstance(r, dict) and r.get("id") is not None}
        self.assertEqual(by_id[1]["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(by_id[2]["result"], {})
        tools = {t["name"]: t for t in by_id[3]["result"]["tools"]}
        self.assertEqual(set(tools), {
            "get_status", "send_request", "get_result", "list_requests",
            "list_files", "upload_file", "download_file", "read_file", "delete_file",
        })
        self.assertEqual(by_id[4]["error"]["code"], -32601)
        self.assertEqual(by_id[7]["error"]["code"], -32602)
        self.assertFalse(tools["send_request"]["annotations"]["idempotentHint"])
        batches = [r for r in responses if isinstance(r, list)]
        self.assertEqual(batches, [[{"jsonrpc": "2.0", "id": 5, "result": {}}]])
        null_errors = [r["error"]["code"] for r in responses if isinstance(r, dict) and r.get("id") is None]
        self.assertEqual(null_errors, [-32600, -32700, -32600])

    def test_all_nine_tools_end_to_end_and_edge_cases(self):
        self.subscribe_dot()
        opener = MemoryUrlOpener(self.server, "https://bridge.example.com")
        clock = [100.0]

        def advance(secs):
            clock[0] += secs

        srv = self._make_mcp(now_fn=lambda: clock[0], sleep_fn=advance)
        with patch.object(mcp_server.urllib.request, "build_opener", return_value=opener):
            # 1. get_status
            res = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_status", "arguments": {}}},
            ])[0]["result"]
            self.assertFalse(res["isError"])
            self.assertEqual(res["structuredContent"]["self"]["id"], "codex")

            # 2. expected_peer mismatch never leaks token
            bad_srv = self._make_mcp(expected_peer="claude")
            mismatch = self._run_stdio(bad_srv, [
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_status", "arguments": {}}},
            ])[0]["result"]
            self.assertTrue(mismatch["isError"])
            self.assertEqual(mismatch["structuredContent"]["error"], "peer_identity_mismatch")
            self.assertNotIn(self.codex_token, json.dumps(mismatch))

            # 3. send_request pre-validation prevents orphan file uploads when missing file or bad target
            sample = self.directory / "sample.txt"
            sample.write_text("前置文本：你好世界", encoding="utf-8")
            bad_send = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                    "name": "send_request",
                    "arguments": {
                        "to": "dot",
                        "text": "should not upload",
                        "file_paths": [str(sample), str(self.directory / "missing.txt")],
                    },
                }},
            ])[0]["result"]
            self.assertTrue(bad_send["isError"])
            self.assertEqual(bad_send["structuredContent"]["error"], "file_not_found_local")
            self.assertEqual(self.file_store.list_files(), [])

            # 4. upload_file + send_request(wait_seconds=0) + list_requests + get_result + reply
            up = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                    "name": "upload_file", "arguments": {"path": str(sample)},
                }},
            ])[0]["result"]
            self.assertFalse(up["isError"])
            fid = up["structuredContent"]["file_id"]

            sent = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                    "name": "send_request",
                    "arguments": {"to": "dot", "text": "请检查附件", "file_ids": [fid], "wait_seconds": 0},
                }},
            ])[0]["result"]
            self.assertFalse(sent["isError"])
            req_id = sent["structuredContent"]["request_id"]

            # 5. wait_seconds timeout returns timed_out=True with isError=False
            timed = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
                    "name": "get_result", "arguments": {"request_id": req_id, "wait_seconds": 0.2},
                }},
            ])[0]["result"]
            self.assertFalse(timed["isError"])
            self.assertTrue(timed["structuredContent"]["timed_out"])

            # Deliver to Dot & reply
            self.assertTrue(self.dot.dispatch())
            ev = self.sent_dot[-1][3]["data"]
            self.dot.rpc({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "submit_reply", "arguments": {
                    "request_id": req_id, "reply_token": ev["reply_token"], "reply": "Dot 已审查附件",
                }},
            })

            got = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
                    "name": "get_result", "arguments": {"request_id": req_id, "wait_seconds": 5},
                }},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {
                    "name": "list_requests", "arguments": {"state": "answered", "to": "dot"},
                }},
            ])
            self.assertEqual(got[0]["result"]["structuredContent"]["reply"], "Dot 已审查附件")
            self.assertEqual(got[1]["result"]["structuredContent"]["requests"][0]["request_id"], req_id)

            # 6. read_file UTF-8 multi-byte boundary slicing + empty 0-byte file (no 416)
            utf8_file = self.directory / "utf8.txt"
            utf8_file.write_text("你好世界ABC", encoding="utf-8")
            empty_file = self.directory / "empty.txt"
            empty_file.write_bytes(b"")
            png_bytes = b"\x89PNG\r\n\x1a\n" + b"0" * 32
            img_file = self.directory / "tiny.png"
            img_file.write_bytes(png_bytes)
            bin_file = self.directory / "blob.bin"
            bin_file.write_bytes(b"\x00\x01\x02\xff")

            up_all = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "upload_file", "arguments": {"path": str(utf8_file)}}},
                {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "upload_file", "arguments": {"path": str(empty_file)}}},
                {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "upload_file", "arguments": {"path": str(img_file)}}},
                {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "upload_file", "arguments": {"path": str(bin_file)}}},
            ])
            utf8_id = up_all[0]["result"]["structuredContent"]["file_id"]
            empty_id = up_all[1]["result"]["structuredContent"]["file_id"]
            img_id = up_all[2]["result"]["structuredContent"]["file_id"]
            bin_id = up_all[3]["result"]["structuredContent"]["file_id"]

            reads = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": utf8_id, "mode": "text", "offset": 0, "max_bytes": 4},
                }},
                {"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": utf8_id, "mode": "text", "offset": 3, "max_bytes": 64},
                }},
                {"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": empty_id, "mode": "text"},
                }},
                {"jsonrpc": "2.0", "id": 26, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": utf8_id, "mode": "text", "offset": 15},
                }},
                {"jsonrpc": "2.0", "id": 23, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": img_id, "mode": "auto"},
                }},
                {"jsonrpc": "2.0", "id": 24, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": bin_id, "mode": "auto"},
                }},
                {"jsonrpc": "2.0", "id": 25, "method": "tools/call", "params": {
                    "name": "list_files", "arguments": {"limit": 10},
                }},
            ])
            slice1 = reads[0]["result"]["structuredContent"]
            self.assertEqual((slice1["content"], slice1["next_offset"], slice1["eof"]), ("你", 3, False))
            slice2 = reads[1]["result"]["structuredContent"]
            self.assertEqual((slice2["content"], slice2["eof"]), ("好世界ABC", True))
            empty_res = reads[2]["result"]["structuredContent"]
            self.assertEqual((empty_res["content"], empty_res["eof"]), ("", True))
            at_end = reads[3]["result"]["structuredContent"]
            self.assertEqual((at_end["content"], at_end["eof"]), ("", True))
            img_res = reads[4]["result"]
            self.assertEqual(img_res["content"][0]["type"], "image")
            self.assertEqual(base64.b64decode(img_res["content"][0]["data"]), png_bytes)
            self.assertEqual(reads[5]["result"]["structuredContent"]["mode"], "binary")
            self.assertGreaterEqual(len(reads[6]["result"]["structuredContent"]["files"]), 4)

            # 7. download_file requires out_path or out_dir; valid download checks sha256; delete_file removes it.
            dl_err = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 30, "method": "tools/call", "params": {
                    "name": "download_file", "arguments": {"file_id": fid},
                }},
            ])[0]["result"]
            self.assertTrue(dl_err["isError"])
            self.assertEqual(dl_err["structuredContent"]["error"], "invalid_download_destination")

            out_target = self.directory / "downloaded.txt"
            dl_ok = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 31, "method": "tools/call", "params": {
                    "name": "download_file", "arguments": {"file_id": fid, "out_path": str(out_target)},
                }},
                {"jsonrpc": "2.0", "id": 32, "method": "tools/call", "params": {
                    "name": "delete_file", "arguments": {"file_id": fid},
                }},
            ])
            self.assertFalse(dl_ok[0]["result"]["isError"])
            self.assertEqual(out_target.read_text(encoding="utf-8"), "前置文本：你好世界")
            self.assertEqual(dl_ok[1]["result"]["structuredContent"]["state"], "deleted")

    def test_mcp_protocol_and_numeric_json_boundaries(self):
        # Exact MAX_STDIN_LINE + 1 ending with \n must be rejected WITHOUT swallowing the next valid frame.
        srv = self._make_mcp()
        prefix = b'{"jsonrpc":"2.0","id":1,"method":"ping","pad":"'
        suffix = b'"}\n'
        pad_len = (mcp_server.MAX_STDIN_LINE + 1) - len(prefix) - len(suffix)
        exact_over = prefix + (b"x" * pad_len) + suffix
        self.assertEqual(len(exact_over), mcp_server.MAX_STDIN_LINE + 1)
        responses = self._run_stdio(srv, [
            exact_over,
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        ])
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[0], {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid_request"}})
        self.assertEqual(responses[1], {"jsonrpc": "2.0", "id": 2, "result": {}})

        # Batch allowed on 2025-03-26, rejected on 2025-06-18 and 2025-11-25.
        for ver, allow_batch in (("2025-03-26", True), ("2025-06-18", False), ("2025-11-25", False)):
            s = self._make_mcp()
            res = self._run_stdio(s, [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": ver}},
                [{"jsonrpc": "2.0", "id": 2, "method": "ping"}],
            ])
            if allow_batch:
                self.assertEqual(res[1], [{"jsonrpc": "2.0", "id": 2, "result": {}}])
            else:
                self.assertEqual(res[1]["error"]["code"], -32600)

        # NaN/Infinity, huge int 10**400 wait_seconds, 2000-level JSON nesting, and invalid request id types.
        deep_json = ("[" * 2000 + "1" + "]" * 2000).encode("ascii") + b"\n"
        huge_wait = f'{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"get_result","arguments":{{"request_id":"{"a"*32}","wait_seconds":{10**400}}}}}}}\n'.encode("ascii")
        edge_res = self._run_stdio(self._make_mcp(), [
            b'{"jsonrpc":"2.0","id":1,"method":"ping","x":NaN}\n',
            b'{"jsonrpc":"2.0","id":2,"method":"ping","x":Infinity}\n',
            deep_json,
            huge_wait,
            {"jsonrpc": "2.0", "id": True, "method": "ping"},
            {"jsonrpc": "2.0", "id": None, "method": "ping"},
            {"jsonrpc": "2.0", "id": 1.5, "method": "ping"},
            {"jsonrpc": "2.0", "id": 99, "method": "ping"},
        ])
        self.assertEqual(edge_res[0]["error"]["code"], -32700)
        self.assertEqual(edge_res[1]["error"]["code"], -32700)
        self.assertEqual(edge_res[2]["error"]["code"], -32700)
        self.assertEqual(edge_res[3]["id"], 10)
        self.assertEqual(edge_res[3]["error"]["code"], -32602)
        self.assertEqual(edge_res[4]["error"]["code"], -32600)
        self.assertEqual(edge_res[5]["error"]["code"], -32600)
        self.assertEqual(edge_res[6]["error"]["code"], -32600)
        self.assertEqual(edge_res[7], {"jsonrpc": "2.0", "id": 99, "result": {}})

        # Unexpected non-McpError in rpc() returns -32603 internal_error without crashing.
        s_boom = self._make_mcp()
        with patch.object(s_boom, "_result_for", side_effect=RuntimeError("secret-boom")):
            boom = s_boom.rpc({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(boom, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "internal_error"}})

    def test_mcp_read_file_send_request_and_file_edge_cases(self):
        self.subscribe_dot()
        opener = MemoryUrlOpener(self.server, "https://bridge.example.com")
        clock = [100.0]
        srv = self._make_mcp(now_fn=lambda: clock[0], sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s))

        # 1. Omitting expected_peer still rejects non-peer (grok) token with peer_identity_required.
        grok_as_peer = mcp_server.BridgeClient("https://bridge.example.com", self.grok_token, expected_peer=None)
        grok_srv = mcp_server.StdioMcpServer(grok_as_peer)
        with patch.object(mcp_server.urllib.request, "build_opener", return_value=opener):
            err_id = self._run_stdio(grok_srv, [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_status", "arguments": {}}},
            ])[0]["result"]
        self.assertTrue(err_id["isError"])
        self.assertEqual(err_id["structuredContent"]["error"], "peer_identity_required")

        # 2. read_file boundaries against real FileStore via MemoryUrlOpener.
        big_png = b"\x89PNG\r\n\x1a\n" + b"0" * (2 * 1024 * 1024 + 16)
        big_img = self.file_store.save_direct("codex", big_png, len(big_png), filename="big.png", mime_type="image/png")
        utf8_meta = self.file_store.save_direct("codex", "你好世界".encode("utf-8"), 12, filename="zh.txt")
        claude_file = self.file_store.save_direct("claude", b"claude secret", 13, filename="cl.txt")

        with patch.object(mcp_server.urllib.request, "build_opener", return_value=opener):
            r_cases = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": big_img["file_id"], "mode": "auto"},
                }},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": big_img["file_id"], "mode": "image"},
                }},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": utf8_meta["file_id"], "mode": "text", "offset": 100},
                }},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": utf8_meta["file_id"], "mode": "base64", "offset": 0, "max_bytes": 3},
                }},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": utf8_meta["file_id"], "mode": "text", "offset": 0, "max_bytes": 2},
                }},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
                    "name": "delete_file", "arguments": {"file_id": claude_file["file_id"]},
                }},
            ])
        self.assertEqual(r_cases[0]["result"]["structuredContent"]["mode"], "binary")
        self.assertEqual(r_cases[1]["result"]["structuredContent"]["error"], "image_too_large")
        self.assertEqual(r_cases[2]["result"]["structuredContent"]["error"], "offset_out_of_range")
        b64_res = r_cases[3]["result"]["structuredContent"]
        self.assertEqual((b64_res["mode"], base64.b64decode(b64_res["content"])), ("base64", "你".encode("utf-8")))
        self.assertEqual(r_cases[4]["result"]["structuredContent"]["error"], "max_bytes_too_small")
        self.assertEqual((r_cases[5]["result"]["isError"], r_cases[5]["result"]["structuredContent"]["error"]),
                         (True, "file_forbidden"))

        # 3. read_file proxy 200 fallback, Content-Range mismatch, and x-file-sha256 verification.
        large_text = b"A" * (300 * 1024)
        large_meta = self.file_store.save_direct("codex", large_text, len(large_text), filename="large.txt")
        small_png = b"\x89PNG\r\n\x1a\n" + b"1" * 16
        small_img = self.file_store.save_direct("codex", small_png, len(small_png), filename="small.png", mime_type="image/png")

        class _ProxyOpener:
            def __init__(self, mode):
                self.mode = mode
                self.bytes_read = []

            def open(self, req, timeout=None):
                path = req.full_url[len("https://bridge.example.com"):]
                if not path.endswith("/content"):
                    return opener.open(req, timeout=timeout)
                outer = self

                class _TrackedResp:
                    def __init__(self, payload, status, hdrs):
                        self._buf = BytesIO(payload)
                        self.status = status
                        self.headers = hdrs

                    def read(self, n=-1):
                        chunk = self._buf.read(n)
                        outer.bytes_read.append(len(chunk))
                        return chunk

                    def __enter__(self):
                        return self

                    def __exit__(self, *_a):
                        return False

                if self.mode == "proxy_200_large":
                    return _TrackedResp(large_text, 200, {"X-GB-Muse": "1"})
                if self.mode == "proxy_200_small":
                    return _TrackedResp(b"0123456789", 200, {"X-GB-Muse": "1"})
                if self.mode == "bad_206_range":
                    return _TrackedResp(b"0123", 206, {"X-GB-Muse": "1", "Content-Range": "bytes 0-2/10"})
                if self.mode == "lower_sha_ok":
                    return _TrackedResp(small_png, 200, {
                        "X-GB-Muse": "1", "x-file-sha256": hashlib.sha256(small_png).hexdigest().upper(),
                    })
                if self.mode == "sha_header_mismatch":
                    return _TrackedResp(small_png, 200, {"X-GB-Muse": "1", "x-file-sha256": "0" * 64})
                raise AssertionError(self.mode)

        # offset=0 with proxy 200 reads ONLY max_bytes (100), not full 300 KiB.
        p_large = _ProxyOpener("proxy_200_large")
        with patch.object(mcp_server.urllib.request, "build_opener", return_value=p_large):
            res_200_0 = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": large_meta["file_id"], "mode": "text", "offset": 0, "max_bytes": 100},
                }},
            ])[0]["result"]
        self.assertFalse(res_200_0["isError"])
        self.assertEqual(len(res_200_0["structuredContent"]["content"]), 100)
        self.assertEqual(sum(p_large.bytes_read), 100)

        # offset > 256 KiB with proxy 200 returns range_not_supported without reading the body.
        p_large_off = _ProxyOpener("proxy_200_large")
        with patch.object(mcp_server.urllib.request, "build_opener", return_value=p_large_off):
            res_200_off = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": large_meta["file_id"], "mode": "text", "offset": 270000, "max_bytes": 100},
                }},
            ])[0]["result"]
        self.assertTrue(res_200_off["isError"])
        self.assertEqual(res_200_off["structuredContent"]["error"], "range_not_supported")
        self.assertEqual(p_large_off.bytes_read, [])

        # small offset > 0 with proxy 200 works; bad 206 Content-Range raises invalid_content_range.
        small_txt = self.file_store.save_direct("codex", b"0123456789", 10, filename="s.txt")
        with patch.object(mcp_server.urllib.request, "build_opener", return_value=_ProxyOpener("proxy_200_small")):
            res_small = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": small_txt["file_id"], "mode": "text", "offset": 4, "max_bytes": 3},
                }},
            ])[0]["result"]
        self.assertEqual(res_small["structuredContent"]["content"], "456")

        with patch.object(mcp_server.urllib.request, "build_opener", return_value=_ProxyOpener("bad_206_range")):
            res_bad_206 = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": small_txt["file_id"], "mode": "text", "offset": 0, "max_bytes": 4},
                }},
            ])[0]["result"]
        self.assertEqual(res_bad_206["structuredContent"]["error"], "invalid_content_range")

        with patch.object(mcp_server.urllib.request, "build_opener", return_value=_ProxyOpener("lower_sha_ok")):
            res_img_ok = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": small_img["file_id"], "mode": "image"},
                }},
            ])[0]["result"]
        self.assertFalse(res_img_ok["isError"])

        with patch.object(mcp_server.urllib.request, "build_opener", return_value=_ProxyOpener("sha_header_mismatch")):
            res_img_bad = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
                    "name": "read_file", "arguments": {"file_id": small_img["file_id"], "mode": "image"},
                }},
            ])[0]["result"]
        self.assertEqual(res_img_bad["structuredContent"]["error"], "sha256_mismatch")

        # 4. download_file out_dir, whitespace path, force=False/True, both out_path & out_dir; upload_file mime.
        local_f = self.directory / "up.txt"
        local_f.write_text("upload body", encoding="utf-8")
        out_dir = self.directory / "dl_dir"
        with patch.object(mcp_server.urllib.request, "build_opener", return_value=opener):
            f_cases = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                    "name": "upload_file", "arguments": {"path": str(local_f), "mime": "text/plain\r\nX: y"},
                }},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                    "name": "download_file", "arguments": {"file_id": small_txt["file_id"], "out_dir": "   "},
                }},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                    "name": "download_file", "arguments": {"file_id": small_txt["file_id"], "out_path": str(out_dir / "a.txt"), "out_dir": str(out_dir)},
                }},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                    "name": "download_file", "arguments": {"file_id": small_txt["file_id"], "out_dir": str(out_dir)},
                }},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                    "name": "download_file", "arguments": {"file_id": small_txt["file_id"], "out_dir": str(out_dir), "force": False},
                }},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
                    "name": "download_file", "arguments": {"file_id": small_txt["file_id"], "out_dir": str(out_dir), "force": True},
                }},
            ])
        self.assertEqual(f_cases[0]["result"]["structuredContent"]["error"], "invalid_mime_type")
        self.assertEqual(f_cases[1]["result"]["structuredContent"]["error"], "invalid_download_destination")
        self.assertEqual(f_cases[2]["result"]["structuredContent"]["error"], "invalid_download_destination")
        self.assertFalse(f_cases[3]["result"]["isError"])
        self.assertEqual((out_dir / "s.txt").read_bytes(), b"0123456789")
        self.assertEqual(f_cases[4]["result"]["structuredContent"]["error"], "file_already_exists")
        self.assertFalse(f_cases[5]["result"]["isError"])

        # 5. send_request: unreadable pre-check, file_paths upload + dedup, explicit request_id idempotency,
        # POST transport/4xx error preservation, and _poll_result APIError preservation.
        with patch.object(mcp_server.os, "access", return_value=False), \
                patch.object(mcp_server.urllib.request, "build_opener", return_value=opener):
            unreadable_res = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                    "name": "send_request", "arguments": {"to": "dot", "text": "x", "file_paths": [str(local_f)]},
                }},
            ])[0]["result"]
        self.assertEqual(unreadable_res["structuredContent"]["error"], "file_not_readable_local")

        fixed_req_id = identifier()
        idemp_req_id = identifier()
        with patch.object(mcp_server.urllib.request, "build_opener", return_value=opener):
            s_cases = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                    "name": "send_request", "arguments": {
                        "to": "dot", "text": "with file", "request_id": fixed_req_id,
                        "file_paths": [str(local_f)], "file_ids": [small_txt["file_id"], small_txt["file_id"]],
                    },
                }},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                    "name": "send_request", "arguments": {
                        "to": "dot", "text": "with file", "request_id": fixed_req_id,
                        "file_ids": [small_txt["file_id"]],
                    },
                }},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                    "name": "send_request", "arguments": {
                        "to": "dot", "text": "idempotent retry", "request_id": idemp_req_id,
                        "file_ids": [small_txt["file_id"], small_txt["file_id"]],
                    },
                }},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                    "name": "send_request", "arguments": {
                        "to": "dot", "text": "idempotent retry", "request_id": idemp_req_id,
                        "file_ids": [small_txt["file_id"]],
                    },
                }},
            ])
        # Second send with different attachments on same request_id returns 409 with intake=rejected & request_id!
        self.assertFalse(s_cases[0]["result"]["isError"])
        self.assertTrue(self.dot.dispatch())
        sent_atts = self.sent_dot[-1][3]["data"]["attachments"]
        self.assertEqual(len(sent_atts), 2)
        self.assertEqual(sent_atts[1]["file_id"], small_txt["file_id"])
        self.assertTrue(s_cases[1]["result"]["isError"])
        self.assertEqual(s_cases[1]["result"]["structuredContent"]["request_id"], fixed_req_id)
        self.assertEqual(s_cases[1]["result"]["structuredContent"]["intake"], "rejected")
        # Identical retry with explicit request_id + file_ids succeeds idempotently with duplicate=True.
        self.assertFalse(s_cases[2]["result"]["isError"])
        self.assertFalse(s_cases[3]["result"]["isError"])
        self.assertTrue(s_cases[3]["result"]["structuredContent"]["duplicate"])

        # POST transport error preserves request_id & intake="unknown".
        post_err_id = identifier()
        with patch.object(srv.client, "_request_json", side_effect=mcp_server.APIError("transport_URLError")):
            post_err = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                    "name": "send_request", "arguments": {"to": "dot", "text": "lost?", "request_id": post_err_id},
                }},
            ])[0]["result"]
        self.assertTrue(post_err["isError"])
        self.assertEqual(post_err["structuredContent"]["request_id"], post_err_id)
        self.assertEqual(post_err["structuredContent"]["intake"], "unknown")

        # _poll_result APIError preserves request_id, intake="accepted", timed_out=True, poll_error, isError=False.
        poll_err_id = identifier()
        with patch.object(mcp_server.urllib.request, "build_opener", return_value=opener), \
                patch.object(srv.client, "_poll_result", side_effect=mcp_server.APIError("http_502", 502, bridge_response=True)):
            poll_err = self._run_stdio(srv, [
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                    "name": "send_request", "arguments": {
                        "to": "dot", "text": "poll boom", "request_id": poll_err_id, "wait_seconds": 5,
                    },
                }},
            ])[0]["result"]
        self.assertFalse(poll_err["isError"])
        sc = poll_err["structuredContent"]
        self.assertEqual((sc["request_id"], sc["intake"], sc["timed_out"], sc["poll_error"]),
                         (poll_err_id, "accepted", True, "http_502"))
        self.assertIn("get_result", sc["message"])


if __name__ == "__main__":
    unittest.main()
