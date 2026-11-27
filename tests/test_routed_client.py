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


if __name__ == "__main__":
    unittest.main()
