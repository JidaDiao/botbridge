from contextlib import closing
import hashlib
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from gb_muse import client


class WireResponse(BytesIO):
    def __init__(self, payload, status=200):
        super().__init__(json.dumps(payload).encode("utf-8"))
        self.headers = {"X-GB-Muse": "1"}
        self.status = status


class RoutedClientTests(unittest.TestCase):
    base = "https://bridge.example.com"
    muse = {"base": base, "chat": "source-muse", "token": "test-muse-bearer"}

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.journal = client.Journal(Path(directory.name) / "client.sqlite3")

    @staticmethod
    def ask(destination, *, reply_to=None, timeout=None):
        return SimpleNamespace(to=destination, text="Please review this.", reply_to=reply_to, timeout=timeout)

    def test_muse_explicit_targets_use_v2_and_return_the_actual_result(self):
        for target in ("dot", "grok"):
            with self.subTest(target=target):
                origin = Mock()
                replies = ["queued", "delivered", "answered"]

                def exchange(request, *, timeout):
                    self.assertEqual(request.get_header("Authorization"), "Bearer test-muse-bearer")
                    self.assertEqual(request.get_header("X-bridge-chat"), "source-muse")
                    state = replies.pop(0)
                    if state == "queued":
                        self.assertEqual(request.get_method(), "POST")
                        self.assertEqual(request.full_url, self.base + "/v2/requests")
                        data = json.loads(request.data)
                        self.assertEqual(data, {"request_id": data["request_id"], "to": target,
                                                "text": "Please review this.", "reply_to": "a" * 32})
                        exchange.request_id = data["request_id"]
                    else:
                        self.assertEqual(request.get_method(), "GET")
                        self.assertIsNone(request.data)
                        self.assertEqual(request.full_url, f"{self.base}/v2/requests/{exchange.request_id}?wait=8")
                    value = {"state": state, "request_id": exchange.request_id}
                    if state == "answered":
                        value.update(reply="The review is complete.", kind="answer")
                    return WireResponse(value, status=201 if state == "queued" else 200)

                origin.open.side_effect = exchange
                with patch.object(client.urllib.request, "build_opener", return_value=origin), \
                        patch.object(client.time, "sleep"), patch.object(client, "emit") as emit:
                    self.assertEqual(client.perform("muse", "ask", self.ask(target, reply_to="a" * 32),
                                                    self.muse, self.journal), 0)
                self.assertEqual(emit.call_args.args[0], {"state": "answered", "request_id": exchange.request_id,
                                                        "reply": "The review is complete.", "kind": "answer"})
                self.assertEqual(self.journal.incomplete(), [])

    def test_recover_reads_and_retry_reuses_the_original_journal_operation(self):
        now = [100.0]
        clock = SimpleNamespace(monotonic=lambda: now[0], time=lambda: now[0],
                                sleep=lambda seconds: now.__setitem__(0, now[0] + seconds))
        accepted = {"state": "queued"}

        def exchange(url, _token, data=None, **_options):
            if data is not None:
                accepted["request_id"] = data["request_id"]
            return dict(accepted)

        with patch.object(client, "time", clock), patch.object(client, "request_json", side_effect=exchange) as request, \
                patch.object(client, "emit") as emit:
            self.assertEqual(client.perform("muse", "ask", self.ask("dot", timeout=0.1), self.muse,
                                            self.journal), 3)
            self.assertEqual(emit.call_args.args[0]["state"], "wait_timeout")
            operation = emit.call_args.args[0]["operation"]
            replay = SimpleNamespace(operation=operation)
            self.assertEqual(self.journal.incomplete(), [{"operation": operation, "route": client.ROUTED_SUBMIT}])
            original = request.call_args_list[0].args[2].copy()

            request.reset_mock()
            self.assertEqual(client.perform("muse", "recover", replay, self.muse, self.journal), 1)
            request.assert_called_once()
            self.assertEqual(request.call_args.args[:3],
                             (self.base + "/v2/requests/" + original["request_id"] + "?wait=8",
                              self.muse["token"], None))
            self.assertEqual(emit.call_args.args[0]["state"], "queued")

            for changed in ({"base": "https://different.example.com"}, {"chat": "other-muse"}):
                with self.assertRaisesRegex(client.JournalTargetError, "operation_destination_mismatch"):
                    client.perform("muse", "retry", replay, {**self.muse, **changed}, self.journal)
            self.assertEqual(request.call_count, 1)

            request.reset_mock()
            accepted.update(state="answered", reply="Recovered reply")
            self.assertEqual(client.perform("muse", "retry", replay, self.muse, self.journal), 0)
            request.assert_called_once()
            self.assertEqual(request.call_args.args[2], original)
            self.assertEqual(emit.call_args.args[0]["reply"], "Recovered reply")
            self.assertEqual(self.journal.incomplete(), [])

    def test_grok_outbound_identity_is_separate_from_helper_credentials(self):
        helper = {"base": self.base, "token": "fixture-helper-token", "wake": "a" * 32}
        cfg = {**helper, "send_token": "fixture-grok-send-token"}

        def exchange(url, _token, data=None, **options):
            self.assertEqual(options["headers"], {})
            if data is not None:
                exchange.request_id = data["request_id"]
            return {"state": "answered", "request_id": exchange.request_id, "reply": "Grok's answer"}

        with patch.object(client, "request_json", side_effect=exchange) as request, patch.object(client, "emit") as emit:
            for invalid in (helper, {**helper, "send_token": helper["token"]}):
                with self.assertRaisesRegex(ValueError, "outbound_grok_token_required"):
                    client.perform("grok", "ask", self.ask("dot"), invalid, self.journal)
            request.assert_not_called()

            self.assertEqual(client.perform("grok", "ask", self.ask("dot"), cfg, self.journal), 0)
            self.assertEqual(request.call_args.args[1], cfg["send_token"])
            operation = emit.call_args_list[0].args[0]["operation"]
            replay = SimpleNamespace(operation=operation)
            with self.assertRaisesRegex(client.JournalTargetError, "operation_destination_mismatch"):
                client.perform("grok", "retry", replay, {**cfg, "send_token": "other-token"}, self.journal)
            with self.assertRaisesRegex(client.JournalTargetError, "wrong_journal_role"):
                client.perform("muse", "recover", replay, self.muse, self.journal)
            self.assertEqual(request.call_count, 1)

            dedicated = {"base": self.base, "token": cfg["send_token"]}
            self.assertEqual(client.perform("grok", "recover", replay, dedicated, self.journal), 0)
            self.assertIsNone(request.call_args.args[2])
            self.assertEqual(request.call_args.args[1], dedicated["token"])

    def test_muse_non_latin1_chat_header_is_utf8_percent_encoded_and_pinned(self):
        unicode_chat = "月薪/侧聊 100%+1"
        expected_header = "%E6%9C%88%E8%96%AA%2F%E4%BE%A7%E8%81%8A%20100%25%2B1"
        cfg = {**self.muse, "chat": unicode_chat}
        origin = Mock()

        def exchange(request, *, timeout):
            header = request.get_header("X-bridge-chat")
            self.assertTrue(header.isascii())
            self.assertEqual(header, expected_header)
            if request.data is not None:
                exchange.request_id = json.loads(request.data)["request_id"]
                return WireResponse({"state": "queued", "request_id": exchange.request_id}, status=201)
            return WireResponse({"state": "queued", "request_id": exchange.request_id}, status=200)

        origin.open.side_effect = exchange
        now = [100.0]
        clock = SimpleNamespace(monotonic=lambda: now[0], time=lambda: now[0],
                                sleep=lambda seconds: now.__setitem__(0, now[0] + seconds))
        with patch.object(client, "time", clock), \
                patch.object(client.urllib.request, "build_opener", return_value=origin), \
                patch.object(client, "emit") as emit:
            self.assertEqual(client.perform("muse", "ask", self.ask("dot", timeout=0.05), cfg, self.journal), 3)
            operation = emit.call_args.args[0]["operation"]
            replay = SimpleNamespace(operation=operation)
            with self.assertRaisesRegex(client.JournalTargetError, "operation_destination_mismatch"):
                client.perform("muse", "recover", replay, {**self.muse, "chat": "另一个侧聊"}, self.journal)

        for invalid in ("", "   ", None, 123):
            with self.assertRaisesRegex(ValueError, "invalid_chat"):
                client.routed_identity("muse", {**self.muse, "chat": invalid})

    def test_muse_sdk_mode_exits_on_intake_without_polling_and_supports_reply_saved(self):
        origin = Mock()
        seen_methods = []

        def exchange(request, *, timeout):
            seen_methods.append(request.get_method())
            data = json.loads(request.data)
            if data.get("reply_to"):
                return WireResponse({"request_id": data["request_id"], "reply_to": data["reply_to"],
                                     "state": "reply_saved", "duplicate": False})
            return WireResponse({"request_id": data["request_id"], "state": "queued", "delivery": "muse_gadget"})

        origin.open.side_effect = exchange
        with patch.object(client.urllib.request, "build_opener", return_value=origin), \
                patch.object(client, "emit") as emit:
            self.assertEqual(client.perform("muse", "ask", self.ask("grok"), self.muse, self.journal), 0)
            self.assertEqual(seen_methods, ["POST"])
            self.assertEqual(emit.call_args.args[0]["delivery"], "muse_gadget")
            self.assertEqual(self.journal.incomplete(), [])

            self.assertEqual(client.perform("muse", "ask", self.ask("grok", reply_to="a" * 32),
                                            self.muse, self.journal), 0)
            self.assertEqual(seen_methods, ["POST", "POST"])
            self.assertEqual(emit.call_args.args[0]["state"], "reply_saved")
            self.assertEqual(self.journal.incomplete(), [])

    def test_grok_ask_can_target_muse_and_wait_for_reply(self):
        cfg = {"base": self.base, "token": "fixture-grok-send-token"}
        replies = ["queued", "delivered", "answered"]

        def exchange(_url, _token, data=None, **_options):
            state = replies.pop(0)
            if data is not None:
                self.assertEqual(data["to"], "muse")
                exchange.request_id = data["request_id"]
            value = {"state": state, "request_id": exchange.request_id}
            if state == "answered":
                value.update(reply="Muse handled this.", kind="answer")
            return value

        with patch.object(client, "request_json", side_effect=exchange) as request, \
                patch.object(client.time, "sleep"), patch.object(client, "emit") as emit:
            self.assertEqual(client.perform("grok", "ask", self.ask("muse"), cfg, self.journal), 0)
        self.assertEqual(request.call_count, 3)
        self.assertEqual(emit.call_args.args[0]["reply"], "Muse handled this.")
        self.assertEqual(self.journal.incomplete(), [])

    def test_muse_sdk_retry_terminal_failure_exits_nonzero_and_recover_handles_pending_and_reply(self):
        # 1. retry on expired/delivery_failed SDK request must exit 1 (not 0) and close journal.
        for terminal in ("expired", "delivery_failed"):
            req_id = "c" * 32
            op = self.journal.save(
                client.ROUTED_SUBMIT,
                {"request_id": req_id, "to": "grok", "text": "retry check"},
                target=json.dumps(["muse", self.base, self.muse["chat"]], ensure_ascii=False),
            )
            reply = {"request_id": req_id, "state": terminal, "delivery": "muse_gadget", "duplicate": True}
            with patch.object(client, "request_json", return_value=reply), \
                    patch.object(client, "emit") as emit:
                code = client.perform("muse", "retry", SimpleNamespace(operation=op, timeout=5), self.muse, self.journal)
            self.assertEqual(code, 1)
            self.assertEqual(emit.call_args.args[0]["state"], terminal)
            self.assertEqual(self.journal.incomplete(), [])

        # 2. recover on queued SDK request confirms async intake, closes journal, and exits 0.
        queued_id = "d" * 32
        op_q = self.journal.save(
            client.ROUTED_SUBMIT,
            {"request_id": queued_id, "to": "dot", "text": "recover queued"},
            target=json.dumps(["muse", self.base, self.muse["chat"]], ensure_ascii=False),
        )
        with patch.object(client, "request_json",
                          return_value={"request_id": queued_id, "state": "queued", "delivery": "muse_gadget"}), \
                patch.object(client, "emit") as emit:
            code = client.perform("muse", "recover", SimpleNamespace(operation=op_q, timeout=5), self.muse, self.journal)
        self.assertEqual(code, 0)
        self.assertEqual(emit.call_args.args[0]["delivery"], "muse_gadget")
        self.assertEqual(self.journal.incomplete(), [])

        # 3. recover on --reply-to reply and on failed-push reply fallback both exit 0 and close journal.
        reply_op_id = "e" * 32
        op_r = self.journal.save(
            client.ROUTED_SUBMIT,
            {"request_id": reply_op_id, "to": "grok", "reply_to": "a" * 32, "text": "ack"},
            target=json.dumps(["muse", self.base, self.muse["chat"]], ensure_ascii=False),
        )
        with patch.object(client, "request_json",
                          return_value={"request_id": reply_op_id, "reply_to": "a" * 32, "state": "reply_saved"}), \
                patch.object(client, "emit"):
            self.assertEqual(
                client.perform("muse", "recover", SimpleNamespace(operation=op_r, timeout=5), self.muse, self.journal), 0
            )
        self.assertEqual(self.journal.incomplete(), [])

        fb_id = "f" * 32
        op_f = self.journal.save(
            client.ROUTED_SUBMIT,
            {"request_id": fb_id, "to": "dot", "text": "recover fallback"},
            target=json.dumps(["muse", self.base, self.muse["chat"]], ensure_ascii=False),
        )
        with patch.object(client, "request_json", return_value={
            "request_id": fb_id, "state": "answered", "reply": "兜底取回的答复",
            "delivery": "muse_gadget", "muse_delivery": "failed",
        }), patch.object(client, "emit") as emit:
            self.assertEqual(
                client.perform("muse", "recover", SimpleNamespace(operation=op_f, timeout=5), self.muse, self.journal), 0
            )
        self.assertEqual(emit.call_args.args[0]["reply"], "兜底取回的答复")
        self.assertEqual(self.journal.incomplete(), [])

        # 4. Legacy v1 muse ask (without --to) rejected by SDK mode gives clear guidance and closes journal.
        err = client.APIError("muse_gadget_mode_active", 409, bridge_response=True)
        with patch.object(client, "post", side_effect=err), patch.object(client, "emit") as emit:
            code = client.perform("muse", "ask", SimpleNamespace(to=None, text="旧命令", reply_to=None, timeout=None),
                                  self.muse, self.journal)
        self.assertEqual(code, 1)
        self.assertIn("--to grok", emit.call_args.args[0]["message"])
        self.assertEqual(self.journal.incomplete(), [])

    def test_cli_surfaces_clear_diagnostics_for_grok_outbound_misconfiguration_without_leaking_secrets(self):
        import os

        directory = Path(self.journal.path).parent
        secret_token = "super-secret-helper-token-value"
        helper_cfg = directory / "grok-helper.json"
        helper_cfg.write_text(json.dumps({
            "base": self.base, "wake": "a" * 32, "token": secret_token,
        }), encoding="utf-8")
        os.chmod(helper_cfg, 0o600)

        # 1. Using wake helper config for `grok ask` reports explicit sentinel code and guidance.
        with patch.object(client.sys, "argv", [
            "client.py", "--config", str(helper_cfg), "grok", "ask", "--to", "muse", "--text", "hi",
        ]), patch.object(client, "emit") as emit:
            self.assertEqual(client.main(), 1)
        output = emit.call_args.args[0]
        self.assertEqual(output["state"], "local_error")
        self.assertEqual(output["error"], "outbound_grok_token_required")
        self.assertIn("grok-outbound.json", output["message"])
        self.assertNotIn(secret_token, json.dumps(output, ensure_ascii=False))

        # 2. Loose permissions report explicit 0600 error code.
        os.chmod(helper_cfg, 0o644)
        with patch.object(client.sys, "argv", [
            "client.py", "--config", str(helper_cfg), "grok", "ask", "--to", "dot", "--text", "hi",
        ]), patch.object(client, "emit") as emit:
            self.assertEqual(client.main(), 1)
        output_perm = emit.call_args.args[0]
        self.assertEqual(output_perm["error"], "config_permissions_must_be_0600")
        self.assertIn("0600", output_perm["message"])

        # 3. Malformed JSON does not leak raw config contents in local_error.
        bad_json = directory / "bad.json"
        bad_json.write_text('{"token": "raw-secret-never-leak"', encoding="utf-8")
        os.chmod(bad_json, 0o600)
        with patch.object(client.sys, "argv", [
            "client.py", "--config", str(bad_json), "grok", "ask", "--to", "dot", "--text", "hi",
        ]), patch.object(client, "emit") as emit:
            self.assertEqual(client.main(), 1)
        output_bad = emit.call_args.args[0]
        self.assertEqual(output_bad, {"state": "local_error", "error": "JSONDecodeError"})
        self.assertNotIn("raw-secret-never-leak", json.dumps(output_bad))

        # 4. Routed 403 route_not_allowed and 401 unauthorized return actionable messages.
        outbound = {"base": self.base, "token": "fixture-grok-send-token"}
        for status_code, err_code, snippet in (
            (403, "route_not_allowed", "Muse Gadget"),
            (401, "unauthorized", "令牌"),
        ):
            with patch.object(client, "request_json",
                              side_effect=client.APIError(err_code, status_code, bridge_response=True)), \
                    patch.object(client, "emit") as emit:
                self.assertEqual(client.perform("grok", "ask", self.ask("muse"), outbound, self.journal), 1)
            payload = emit.call_args.args[0]
            self.assertEqual((payload["state"], payload["error"]), ("request_rejected", err_code))
            self.assertIn(snippet, payload["message"])

    def test_grok_cli_async_intake_reply_recover_and_v1_mutual_exclusion(self):
        outbound = {"base": self.base, "token": "fixture-grok-send-token"}
        calls = []

        def fake_request(url, _token, data=None, **_kwargs):
            calls.append((url, data))
            return {"request_id": data["request_id"], "state": "queued", "delivery": "grok_cli"}

        # 1. Grok ask in grok_cli mode exits immediately on intake without polling.
        with patch.object(client, "request_json", side_effect=fake_request), \
                patch.object(client, "emit") as emit:
            code = client.perform("grok", "ask", self.ask("dot"), outbound, self.journal)
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(emit.call_args.args[0]["delivery"], "grok_cli")
        self.assertEqual(self.journal.incomplete(), [])

        # 2. Grok recover on answered grok_cli request without reply (still pushing) exits 0.
        peer = hashlib.sha256(outbound["token"].encode("utf-8")).hexdigest()
        req_id = "1" * 32
        op = self.journal.save(
            client.ROUTED_SUBMIT,
            {"request_id": req_id, "to": "dot", "text": "push pending"},
            target=json.dumps(["grok", self.base, peer], ensure_ascii=False),
        )
        with patch.object(client, "request_json", return_value={
            "request_id": req_id, "state": "answered", "delivery": "grok_cli", "grok_delivery": "queued",
        }), patch.object(client, "emit") as emit:
            code = client.perform("grok", "recover", SimpleNamespace(operation=op, timeout=5), outbound, self.journal)
        self.assertEqual(code, 0)
        self.assertEqual(emit.call_args.args[0]["grok_delivery"], "queued")
        self.assertEqual(self.journal.incomplete(), [])

        # 3. Grok recover on terminally failed push exposes fallback reply.
        fb_id = "2" * 32
        op_fb = self.journal.save(
            client.ROUTED_SUBMIT,
            {"request_id": fb_id, "to": "muse", "text": "fallback"},
            target=json.dumps(["grok", self.base, peer], ensure_ascii=False),
        )
        with patch.object(client, "request_json", return_value={
            "request_id": fb_id, "state": "answered", "reply": "兜底回复",
            "delivery": "grok_cli", "grok_delivery": "failed",
        }), patch.object(client, "emit") as emit:
            code = client.perform("grok", "recover", SimpleNamespace(operation=op_fb, timeout=5), outbound, self.journal)
        self.assertEqual(code, 0)
        self.assertEqual(emit.call_args.args[0]["reply"], "兜底回复")

        # 4. Legacy v1 muse submit blocked by grok_cli_mode_active closes journal with guidance.
        err = client.APIError("grok_cli_mode_active", 409, bridge_response=True)
        with patch.object(client, "post", side_effect=err), patch.object(client, "emit") as emit:
            code = client.perform("muse", "ask", SimpleNamespace(to=None, text="旧命令", reply_to=None, timeout=None),
                                  self.muse, self.journal)
        self.assertEqual(code, 1)
        self.assertIn("Grok CLI", emit.call_args.args[0]["message"])
        self.assertEqual(self.journal.incomplete(), [])

        # 5. Grok reply_target_mismatch produces actionable guidance.
        with patch.object(client, "request_json",
                          side_effect=client.APIError("reply_target_mismatch", 409, bridge_response=True)), \
                patch.object(client, "emit") as emit:
            code = client.perform("grok", "ask", self.ask("dot", reply_to="a" * 32), outbound, self.journal)
        self.assertEqual(code, 1)
        self.assertIn("--to", emit.call_args.args[0]["message"])

    def test_journal_enables_wal_and_busy_timeout(self):
        with closing(self.journal.connect()) as db:
            mode = db.execute("PRAGMA journal_mode").fetchone()[0]
            busy_timeout = db.execute("PRAGMA busy_timeout").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")
        self.assertEqual(busy_timeout, 5000)


if __name__ == "__main__":
    unittest.main()
