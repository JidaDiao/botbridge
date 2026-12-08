"""Sign MCP Events callbacks and deliver them over pinned HTTPS connections."""

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import queue
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit


_REQUEST_LIMIT = 256 * 1024
_RESPONSE_LIMIT = 16 * 1024
_TIMEOUT = 10.0
_CONNECT_TIMEOUT = 3.0
_OPENAI_CALLBACK_HOST = "connectors.api.openai.com"
_PUBLIC_DNS_HOST = "cloudflare-dns.com"
_PUBLIC_DNS_PATH = "/dns-query?name=connectors.api.openai.com&type=A"
_DNS_JSON = "application/dns-json"
_MAX_CNAME_LINKS = 4
_MAX_DOH_CACHE_SECONDS = 60.0
_DNS_WORKERS = threading.BoundedSemaphore(8)
_SSL_CONTEXT = None
_SSL_CONTEXT_LOCK = threading.Lock()
_DOH_CACHE = {}
_DOH_CACHE_LOCK = threading.Lock()
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_HEADER_ID = re.compile(r"[a-zA-Z0-9._-]{1,128}")
_PUBLIC_V6 = ipaddress.ip_network("2000::/3")
_SPECIAL_IPV4 = tuple(map(ipaddress.ip_network, (
    "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "240.0.0.0/4",
)))
_SPECIAL_IPV6 = tuple(map(ipaddress.ip_network, (
    "2001::/23", "2002::/16", "3fff::/20",
)))


class CallbackError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _target(url):
    if (not isinstance(url, str) or len(url) > 4096
            or any(not 33 <= ord(char) <= 126 for char in url)
            or "#" in url or "\\" in url):
        raise CallbackError("invalid_callback")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
    except ValueError:
        raise CallbackError("invalid_callback") from None
    if (parsed.scheme != "https" or not host or len(host) > 253
            or parsed.netloc.lower() not in (host, f"{host}:443")):
        raise CallbackError("invalid_callback")
    labels = host.split(".")
    if len(labels) < 2 or labels[-1].isdigit() or any(
        not _HOST_LABEL.fullmatch(label) for label in labels
    ):
        raise CallbackError("invalid_callback")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return host, path


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise CallbackError("timeout")
    return remaining


def _dns_call(query, deadline):
    # The OS resolver has no portable timeout. Bound waiting time and limit
    # orphaned workers if system DNS outlives the callback deadline.
    if not _DNS_WORKERS.acquire(timeout=_remaining(deadline)):
        raise CallbackError("timeout")
    result = queue.Queue(maxsize=1)

    def worker():
        try:
            result.put((query(), None))
        except Exception as error:
            result.put((None, error))
        finally:
            _DNS_WORKERS.release()

    try:
        threading.Thread(target=worker, daemon=True).start()
    except RuntimeError:
        _DNS_WORKERS.release()
        raise CallbackError("callback_unreachable") from None
    try:
        value, error = result.get(timeout=_remaining(deadline))
    except queue.Empty:
        raise CallbackError("timeout") from None
    if error is not None:
        raise error
    return value


def _resolve(host, deadline):
    try:
        answers = _dns_call(
            lambda: socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP),
            deadline,
        )
    except OSError:
        raise CallbackError("callback_unreachable") from None
    if not answers:
        raise CallbackError("callback_unreachable")

    addresses = []
    for family, _, _, _, sockaddr in answers:
        if family == socket.AF_INET:
            address = ipaddress.IPv4Address(sockaddr[0])
        elif family == socket.AF_INET6 and sockaddr[2:] == (0, 0):
            address = ipaddress.IPv6Address(sockaddr[0])
            address = address.ipv4_mapped or address
        else:
            raise CallbackError("unsafe_callback")
        if not _public(address):
            raise CallbackError("unsafe_callback")
        if address not in addresses:
            addresses.append(address)
    return addresses


def _public(address):
    if (not address.is_global or address.is_multicast or address.is_reserved
            or address.is_loopback or address.is_link_local):
        return False
    if address.version == 4:
        return all(address not in network for network in _SPECIAL_IPV4)
    return address in _PUBLIC_V6 and all(address not in network for network in _SPECIAL_IPV6)


def _connect(host, addresses, deadline, context):
    timeout = False
    for address in addresses:
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        sockaddr = (str(address), 443)
        if family == socket.AF_INET6:
            sockaddr += (0, 0)
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(min(_remaining(deadline), _CONNECT_TIMEOUT))
            sock.connect(sockaddr)
            sock.settimeout(min(_remaining(deadline), _CONNECT_TIMEOUT))
            return context.wrap_socket(sock, server_hostname=host)
        except (OSError, CallbackError) as error:
            if sock is not None:
                sock.close()
            if isinstance(error, CallbackError):
                raise
            timeout = isinstance(error, TimeoutError)
    _remaining(deadline)
    raise CallbackError("timeout" if timeout else "callback_unreachable")


def _interrupt(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _ssl_context():
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        with _SSL_CONTEXT_LOCK:
            if _SSL_CONTEXT is None:
                _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


def clear_dns_cache():
    with _DOH_CACHE_LOCK:
        _DOH_CACHE.clear()


def _request(host, path, addresses, deadline, *, method, headers, payload=None, content_type=None):
    context = _ssl_context()
    connection = http.client.HTTPSConnection(host, timeout=_remaining(deadline), context=context)
    timer = None
    try:
        if addresses is None:
            # Only the fixed DoH bootstrap may use system DNS with TLS verification.
            connection.connect()
        else:
            # The TLS socket already verified the hostname and connected to
            # the validated IP. HTTPConnection must not resolve it again.
            connection.sock = _connect(host, addresses, deadline, context)
        remaining = _remaining(deadline)
        connection.sock.settimeout(remaining)
        timer = threading.Timer(remaining, _interrupt, args=(connection.sock,))
        timer.daemon = True
        timer.start()
        connection.request(method, path, body=payload, headers=headers)
        with connection.getresponse() as response:
            status = response.status
            if not 200 <= status < 300 or status == 204:
                return status, None
            if content_type is not None:
                mime_type = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
                if mime_type != content_type:
                    return status, None
            try:
                raw = response.read(_RESPONSE_LIMIT + 1)
            except (OSError, http.client.HTTPException):
                return status, None
        return status, raw if len(raw) <= _RESPONSE_LIMIT else None
    finally:
        if timer is not None:
            timer.cancel()
        connection.close()


def _post(host, path, addresses, deadline, headers, payload):
    status, raw = _request(host, path, addresses, deadline,
                           method="POST", headers=headers, payload=payload)
    if raw is None:
        return status, None
    try:
        body = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return status, None
    return status, body if isinstance(body, dict) else None


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON member")
        value[key] = item
    return value


def _invalid_json_constant(_value):
    raise ValueError("invalid JSON number")


def _dns_name(name):
    if not isinstance(name, str) or not name.isascii():
        raise ValueError
    host = name.removesuffix(".").lower()
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or labels[-1].isdigit() or any(
        not _HOST_LABEL.fullmatch(label) for label in labels
    ):
        raise ValueError
    return host


def _dns_record(record):
    if not isinstance(record, dict) or type(record.get("type")) is not int:
        raise ValueError
    return _dns_name(record.get("name")), record["type"]


def _a_records_for_callback(answers):
    aliases = {}
    owners = {}
    alias_ttls = {}
    owner_ttls = {}
    for record in answers:
        owner, record_type = _dns_record(record)
        ttl = record.get("TTL")
        data = record.get("data")
        if type(ttl) is not int or not 0 <= ttl <= 0xFFFFFFFF or not isinstance(data, str):
            raise ValueError
        if record_type == 5:
            target = _dns_name(data)
            if aliases.setdefault(owner, target) != target:
                raise ValueError
            alias_ttls[owner] = min(alias_ttls[owner], ttl) if owner in alias_ttls else ttl
        elif record_type == 1:
            address = ipaddress.IPv4Address(data)
            if not _public(address):
                raise ValueError
            addresses = owners.setdefault(owner, [])
            if address not in addresses:
                addresses.append(address)
            owner_ttls[owner] = min(owner_ttls[owner], ttl) if owner in owner_ttls else ttl
        else:
            raise ValueError

    # Trust only the single chain from the validated question to its terminal
    # A records. Unrelated records and A data on alias owners are ambiguous.
    owner = _OPENAI_CALLBACK_HOST
    visited = set()
    min_ttl = None
    while owner in aliases:
        if owner in visited or len(visited) >= _MAX_CNAME_LINKS:
            raise ValueError
        visited.add(owner)
        ttl = alias_ttls[owner]
        min_ttl = ttl if min_ttl is None else min(min_ttl, ttl)
        owner = aliases[owner]
    if len(visited) != len(aliases) or owners.keys() != {owner}:
        raise ValueError
    terminal_ttl = owner_ttls[owner]
    min_ttl = terminal_ttl if min_ttl is None else min(min_ttl, terminal_ttl)
    return owners[owner], min_ttl


def _public_dns_records(raw) -> tuple[list[ipaddress.IPv4Address], int]:
    try:
        response = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                              parse_constant=_invalid_json_constant)
        if (not isinstance(response, dict) or type(response.get("Status")) is not int
                or response["Status"] != 0 or response.get("TC") is not False):
            raise ValueError
        questions = response.get("Question")
        answers = response.get("Answer")
        if (not isinstance(questions, list) or len(questions) != 1
                or _dns_record(questions[0]) != (_OPENAI_CALLBACK_HOST, 1)
                or not isinstance(answers, list) or not answers):
            raise ValueError
        return _a_records_for_callback(answers)
    except (ValueError, RecursionError):
        raise CallbackError("unsafe_callback") from None


def _public_dns_addresses(raw):
    return _public_dns_records(raw)[0]


def resolve_openai_callback(host, deadline):
    """Optionally recover public A records from unusable system DNS for this one callback."""
    try:
        return _resolve(host, deadline)
    except CallbackError as exc:
        if host != _OPENAI_CALLBACK_HOST or exc.reason != "unsafe_callback":
            raise

    now = time.monotonic()
    with _DOH_CACHE_LOCK:
        cached = _DOH_CACHE.get(host)
        if cached is not None:
            expires_monotonic, cached_addresses = cached
            if expires_monotonic > now:
                return list(cached_addresses)
            _DOH_CACHE.pop(host, None)

    def query():
        return _request(_PUBLIC_DNS_HOST, _PUBLIC_DNS_PATH, None, deadline,
                        method="GET", headers={"Accept": _DNS_JSON, "Connection": "close"},
                        content_type=_DNS_JSON)

    try:
        status, raw = _dns_call(query, deadline)
    except TimeoutError:
        raise CallbackError("timeout") from None
    except (OSError, http.client.HTTPException, ValueError):
        reason = "timeout" if time.monotonic() >= deadline else "callback_unreachable"
        raise CallbackError(reason) from None
    _remaining(deadline)
    if status != 200 or raw is None:
        raise CallbackError("unsafe_callback")
    addresses, min_ttl = _public_dns_records(raw)
    if min_ttl > 0:
        expires_at = time.monotonic() + min(min_ttl, _MAX_DOH_CACHE_SECONDS)
        with _DOH_CACHE_LOCK:
            _DOH_CACHE[host] = (expires_at, tuple(addresses))
    return addresses


def signed_post(url, secret, subscription_id, event_id, body, *, resolve=None):
    """Return the callback status and any small JSON object it supplies."""
    host, path = _target(url)
    if (not isinstance(secret, bytes) or not 24 <= len(secret) <= 64
            or not isinstance(subscription_id, str) or not _HEADER_ID.fullmatch(subscription_id)
            or not isinstance(event_id, str) or not _HEADER_ID.fullmatch(event_id)
            or not isinstance(body, dict)):
        raise CallbackError("invalid_payload")
    try:
        payload = json.dumps(body, ensure_ascii=False, separators=(",", ":"),
                             allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise CallbackError("invalid_payload") from None
    if len(payload) > _REQUEST_LIMIT:
        raise CallbackError("payload_too_large")
    deadline = time.monotonic() + _TIMEOUT
    try:
        addresses = (resolve or _resolve)(host, deadline)
        if not addresses or not all(_public(address) for address in addresses):
            raise CallbackError("unsafe_callback")
        timestamp = str(int(time.time()))
        signed = f"{event_id}.{timestamp}.".encode("ascii") + payload
        digest = base64.b64encode(hmac.digest(secret, signed, hashlib.sha256)).decode("ascii")
        return _post(host, path, addresses, deadline, {
            "Content-Type": "application/json",
            "Connection": "close",
            "webhook-id": event_id,
            "webhook-timestamp": timestamp,
            "webhook-signature": f"v1,{digest}",
            "X-MCP-Subscription-Id": subscription_id,
        }, payload)
    except TimeoutError:
        raise CallbackError("timeout") from None
    except (OSError, http.client.HTTPException, ValueError):
        reason = "timeout" if time.monotonic() >= deadline else "callback_unreachable"
        raise CallbackError(reason) from None
