from copy import deepcopy
import ipaddress
import json
import ssl
from threading import Event
import time
import unittest
from unittest.mock import MagicMock, patch

from gb_muse import dot_events


OPENAI_HOST = "connectors.api.openai.com"
DOH_HOST = "cloudflare-dns.com"
ALIAS_HOST = OPENAI_HOST + ".cdn.cloudflare.net"
DOH_PATH = "/dns-query?name=connectors.api.openai.com&type=A"
MIME = "application/dns-json"
PUBLIC_IPS = [ipaddress.IPv4Address("104.18.38.184"), ipaddress.IPv4Address("172.64.149.72")]


def dns_response():
    return {
        "Status": 0,
        "TC": False,
        "Question": [{"name": OPENAI_HOST + ".", "type": 1}],
        "Answer": [
            {"name": OPENAI_HOST + ".", "type": 1, "TTL": 60, "data": str(address)}
            for address in PUBLIC_IPS
        ],
    }


def cname_answer(owner, target):
    return {"name": owner, "type": 5, "TTL": 30, "data": target}


def dns_cname_response():
    response = dns_response()
    response["Question"][0]["name"] = OPENAI_HOST
    response["Answer"] = [
        cname_answer(OPENAI_HOST, ALIAS_HOST + "."),
        *[{**record, "name": ALIAS_HOST} for record in response["Answer"]],
    ]
    return response

class DotPublicDnsTests(unittest.TestCase):
    def setUp(self):
        dot_events.clear_dns_cache()

    def test_native_public_resolution_uses_no_doh(self):
        deadline = time.monotonic() + 5
        with patch.object(dot_events, "_resolve", return_value=PUBLIC_IPS) as native, \
             patch.object(dot_events, "_request") as request:
            self.assertEqual(dot_events.resolve_openai_callback(OPENAI_HOST, deadline), PUBLIC_IPS)
        native.assert_called_once_with(OPENAI_HOST, deadline)
        request.assert_not_called()

    def test_fallback_only_for_exact_host_and_unsafe_dns(self):
        cases = [
            (OPENAI_HOST + ".example.com", "unsafe_callback"),
            ("other.example.com", "unsafe_callback"),
            (OPENAI_HOST, "callback_unreachable"),
            (OPENAI_HOST, "timeout"),
        ]
        for host, reason in cases:
            with self.subTest(host=host, reason=reason):
                deadline = time.monotonic() + 5
                with patch.object(dot_events, "_resolve", side_effect=dot_events.CallbackError(reason)), \
                     patch.object(dot_events, "_request") as request:
                    with self.assertRaisesRegex(dot_events.CallbackError, reason):
                        dot_events.resolve_openai_callback(host, deadline)
                request.assert_not_called()

    def test_default_sender_does_not_fallback(self):
        with patch.object(dot_events, "_resolve", side_effect=dot_events.CallbackError("unsafe_callback")), \
             patch.object(dot_events, "_request") as request, \
             patch.object(dot_events, "_post") as post:
            with self.assertRaisesRegex(dot_events.CallbackError, "unsafe_callback"):
                dot_events.signed_post("https://" + OPENAI_HOST + "/event",
                                       b"s" * 32, "subscription", "event", {})
        request.assert_not_called()
        post.assert_not_called()

    def test_fallback_uses_fixed_query_and_pins_only_resolved_public_callback(self):
        with patch.object(dot_events, "_resolve", side_effect=dot_events.CallbackError("unsafe_callback")) as native, \
             patch.object(dot_events, "_request", return_value=(200, json.dumps(dns_cname_response()).encode())) as request, \
             patch.object(dot_events, "_post", return_value=(204, None)) as post:
            self.assertEqual(dot_events.signed_post(
                "https://" + OPENAI_HOST + "/private-callback",
                b"s" * 32, "subscription", "event", {"text": "private text"},
                resolve=dot_events.resolve_openai_callback,
            ), (204, None))

        host, path, dns_addresses, deadline = request.call_args.args
        self.assertEqual((host, path, dns_addresses), (DOH_HOST, DOH_PATH, None))
        self.assertEqual(request.call_args.kwargs, {
            "method": "GET", "headers": {"Accept": MIME, "Connection": "close"}, "content_type": MIME,
        })
        native.assert_called_once_with(OPENAI_HOST, deadline)
        self.assertEqual(post.call_args.args[:4], (OPENAI_HOST, "/private-callback", PUBLIC_IPS, deadline))

    def test_doh_refuses_private_malformed_or_wrong_owner_answers(self):
        common = dns_response()
        cases = []
        for data in ("127.0.0.1", "10.0.0.1", "198.18.0.1", "198.51.100.10", "::ffff:127.0.0.1", "1.1.1.999"):
            answer = deepcopy(common["Answer"][1])
            answer["data"] = data
            cases.append({**common, "Answer": [common["Answer"][0], answer]})
        cases += [
            {**common, "Status": False},
            {**common, "Status": 3},
            {**common, "TC": True},
            {**common, "Question": [{"name": OPENAI_HOST, "type": True}]},
            {**common, "Question": [{"name": OPENAI_HOST, "type": 28}]},
            {**common, "Answer": [{"name": "elsewhere.example.com", "type": 1, "TTL": 30, "data": "1.1.1.1"}]},
            {**common, "Answer": [{**common["Answer"][0], "TTL": -1}]},
            {**common, "Answer": [{**common["Answer"][0], "type": 5}]},
            {**common, "Answer": []},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(dot_events.CallbackError, "unsafe_callback"):
                    dot_events._public_dns_addresses(json.dumps(payload).encode())
        with self.assertRaisesRegex(dot_events.CallbackError, "unsafe_callback"):
            dot_events._public_dns_addresses(b'{"Status":5,' + json.dumps(common).encode()[1:])

    def test_valid_direct_and_cname_records_preserve_public_address_order(self):
        response = dns_cname_response()
        root_alias, *a_records = response["Answer"]
        terminal_alias = "cdn-rotation.example.net"
        two_links = {**response, "Answer": [
            *[{**record, "name": terminal_alias} for record in a_records],
            cname_answer(ALIAS_HOST + ".", terminal_alias + "."),
            root_alias,
        ]}
        for data in (dns_response(), response, two_links):
            with self.subTest(data=data):
                self.assertEqual(dot_events._public_dns_addresses(json.dumps(data).encode()), PUBLIC_IPS)

    def test_cname_chain_refuses_conflicts_cycles_unrelated_and_mixed_records(self):
        response = dns_cname_response()
        root_alias, *a_records = response["Answer"]
        unrelated = "unrelated.example.net"
        chain = [OPENAI_HOST, *[f"edge-{index}.example.net" for index in range(5)]]
        cases = [
            [*response["Answer"], cname_answer(OPENAI_HOST, unrelated)],
            [*response["Answer"], cname_answer(ALIAS_HOST, OPENAI_HOST)],
            [*response["Answer"], cname_answer(unrelated, ALIAS_HOST)],
            [*response["Answer"], {**a_records[0], "name": unrelated}],
            [*response["Answer"], {**a_records[0], "name": OPENAI_HOST}],
            [root_alias, {**a_records[0], "data": "127.0.0.1"}, a_records[1]],
            [root_alias],
            [*[cname_answer(owner, target) for owner, target in zip(chain, chain[1:])],
             {**a_records[0], "name": chain[-1]}],
        ]
        for answers in cases:
            with self.subTest(answers=answers):
                with self.assertRaisesRegex(dot_events.CallbackError, "unsafe_callback"):
                    dot_events._public_dns_addresses(json.dumps({**response, "Answer": answers}).encode())

    def test_redirect_is_not_followed(self):
        connection = MagicMock()
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 302
        response.getheader.return_value = "https://other.example.com/"
        deadline = time.monotonic() + 5
        with patch.object(dot_events, "_resolve", side_effect=dot_events.CallbackError("unsafe_callback")), \
             patch.object(dot_events.http.client, "HTTPSConnection", return_value=connection) as client:
            with self.assertRaisesRegex(dot_events.CallbackError, "unsafe_callback"):
                dot_events.resolve_openai_callback(OPENAI_HOST, deadline)

        client.assert_called_once()
        self.assertEqual(client.call_args.args, (DOH_HOST,))
        context = client.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertGreater(client.call_args.kwargs["timeout"], 0)
        self.assertLessEqual(client.call_args.kwargs["timeout"], 5)
        connection.connect.assert_called_once_with()
        connection.request.assert_called_once_with(
            "GET", DOH_PATH, body=None, headers={"Accept": MIME, "Connection": "close"},
        )
        response.read.assert_not_called()
        connection.close.assert_called_once_with()

    def test_deadline_bounds_a_stalled_doh_request(self):
        deadline = time.monotonic() + 0.10
        release = Event()
        try:
            with patch.object(dot_events, "_resolve", side_effect=dot_events.CallbackError("unsafe_callback")), \
                 patch.object(dot_events, "_request", side_effect=lambda *_args, **_kwargs: release.wait(2)):
                with self.assertRaisesRegex(dot_events.CallbackError, "timeout"):
                    dot_events.resolve_openai_callback(OPENAI_HOST, deadline)
        finally:
            release.set()

    def test_doh_fallback_caches_records_for_subsequent_calls(self):
        payload = json.dumps(dns_cname_response()).encode()
        deadline = time.monotonic() + 5
        with patch.object(dot_events, "_resolve", side_effect=dot_events.CallbackError("unsafe_callback")) as native, \
             patch.object(dot_events, "_request", return_value=(200, payload)) as request:
            first = dot_events.resolve_openai_callback(OPENAI_HOST, deadline)
            second = dot_events.resolve_openai_callback(OPENAI_HOST, deadline)
        self.assertEqual(first, PUBLIC_IPS)
        self.assertEqual(second, PUBLIC_IPS)
        self.assertIsNot(first, second)
        self.assertEqual(native.call_count, 2)
        request.assert_called_once()

    def test_doh_cache_expires_after_min_ttl_and_caps_max_ttl(self):
        payload = json.dumps(dns_cname_response()).encode()
        clock = [100.0]
        with patch.object(dot_events.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(dot_events, "_resolve", side_effect=dot_events.CallbackError("unsafe_callback")), \
             patch.object(dot_events, "_request", return_value=(200, payload)) as request:
            self.assertEqual(dot_events.resolve_openai_callback(OPENAI_HOST, 1000.0), PUBLIC_IPS)
            clock[0] = 129.0
            self.assertEqual(dot_events.resolve_openai_callback(OPENAI_HOST, 1000.0), PUBLIC_IPS)
            clock[0] = 130.0
            self.assertEqual(dot_events.resolve_openai_callback(OPENAI_HOST, 1000.0), PUBLIC_IPS)
        self.assertEqual(request.call_count, 2)

        dot_events.clear_dns_cache()
        long_ttl = dns_response()
        for record in long_ttl["Answer"]:
            record["TTL"] = 300
        long_payload = json.dumps(long_ttl).encode()
        clock[0] = 200.0
        with patch.object(dot_events.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(dot_events, "_resolve", side_effect=dot_events.CallbackError("unsafe_callback")), \
             patch.object(dot_events, "_request", return_value=(200, long_payload)) as request:
            self.assertEqual(dot_events.resolve_openai_callback(OPENAI_HOST, 1000.0), PUBLIC_IPS)
            clock[0] = 259.0
            self.assertEqual(dot_events.resolve_openai_callback(OPENAI_HOST, 1000.0), PUBLIC_IPS)
            clock[0] = 260.0
            self.assertEqual(dot_events.resolve_openai_callback(OPENAI_HOST, 1000.0), PUBLIC_IPS)
        self.assertEqual(request.call_count, 2)

    def test_doh_zero_ttl_is_not_cached(self):
        zero_ttl = dns_response()
        zero_ttl["Answer"][0]["TTL"] = 0
        payload = json.dumps(zero_ttl).encode()
        deadline = time.monotonic() + 5
        with patch.object(dot_events, "_resolve", side_effect=dot_events.CallbackError("unsafe_callback")), \
             patch.object(dot_events, "_request", return_value=(200, payload)) as request:
            self.assertEqual(dot_events.resolve_openai_callback(OPENAI_HOST, deadline), PUBLIC_IPS)
            self.assertEqual(dot_events.resolve_openai_callback(OPENAI_HOST, deadline), PUBLIC_IPS)
        self.assertEqual(request.call_count, 2)

    def test_ssl_context_reuses_default_verified_context(self):
        first = dot_events._ssl_context()
        second = dot_events._ssl_context()
        self.assertIsInstance(first, ssl.SSLContext)
        self.assertIs(first, second)
        self.assertTrue(first.check_hostname)
        self.assertEqual(first.verify_mode, ssl.CERT_REQUIRED)
