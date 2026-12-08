"""Serve read-only snapshots of the deployed bridge."""

import argparse
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import re
import shlex
import socket
import sqlite3
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen


SERVICE = "gb-muse.service"
DEFAULT_DATABASE = Path("~/.local/share/gb-muse/bridge.sqlite3")
REQUEST_ID = re.compile(r"[0-9a-f]{32}")
DOT_OWNER = re.compile(r"[0-9a-f]{64}")
HISTORY_PAGE = 60
TAILNET = IPv4Network("100.64.0.0/10")
METADATA_SECONDS = 15
REQUESTS = """
    WITH observed AS (
        SELECT r.id, r.submitted, r.wait_end, r.delivered, a.saved, a.kind,
            CASE
                WHEN r.delivered IS NOT NULL THEN 'delivered'
                WHEN a.saved IS NOT NULL THEN 'saved'
                WHEN r.wait_end IS NOT NULL OR w.phase = 'rejected'
                    OR (w.phase = 'released' AND r.claim IS NULL) THEN 'ended'
                WHEN r.claim IS NOT NULL THEN 'claimed'
                ELSE 'queued'
            END AS state
        FROM requests r JOIN runs w ON w.id = r.wake LEFT JOIN results a ON a.request = r.id
    )
"""
EVENT = re.compile(
    r"\b(?:INFO|WARNING|ERROR) "
    r"(submit|helper_pull|answer|ack|wake_queued|wake_accepted|wake_rejected|wake_unknown|"
    r"status_unavailable|bridge_ready|wake_worker_storage_error|bridge_storage_error|"
    r"dot_subscription_available|dot_subscription_unavailable|"
    r"dot_reply_subscription_available|dot_reply_subscription_unavailable|dot_outbox_expired|"
    r"route_expired|"
    r"muse_delivery_accepted|muse_delivery_failed|muse_outbox_expired|"
    r"muse_gadget_available|muse_gadget_unavailable|"
    r"grok_cli_delivery_accepted|grok_cli_delivery_failed|grok_cli_delivery_uncertain|"
    r"grok_cli_reconciled|grok_cli_outbox_expired|grok_cli_available|grok_cli_unavailable|"
    r"file_uploaded|file_deleted|file_expired_cleaned)\b"
)
GROK_CLI_PROBE_STALE_SECONDS = 300


def command(*args, timeout=3, input=None):
    return subprocess.run(args, input=input, text=True, capture_output=True,
                          check=True, timeout=timeout).stdout


def service_status():
    raw = command("systemctl", "--user", "show", SERVICE,
                  "--property=LoadState,ActiveState,SubState,MainPID,NRestarts,"
                  "ActiveEnterTimestampMonotonic,MemoryCurrent")
    properties = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)

    def number(name):
        value = properties.get(name, "")
        return int(value) if value.isdecimal() and int(value) < 2**64 - 1 else None

    active_since = number("ActiveEnterTimestampMonotonic")
    return {
        "load": properties.get("LoadState"), "state": properties.get("ActiveState"),
        "detail": properties.get("SubState"), "pid": number("MainPID") or None,
        "restarts": number("NRestarts"), "memory": number("MemoryCurrent"),
        "uptime": max(0, int(time.monotonic() - active_since / 1_000_000))
        if active_since and properties.get("ActiveState") == "active" else None,
    }


def open_ledger(path):
    uri = path.expanduser().absolute().as_uri() + "?mode=ro"
    db = sqlite3.connect(uri, uri=True, timeout=2)
    db.row_factory = sqlite3.Row
    return closing(db)


def ledger_status(path, now, *, wake=None, limit=HISTORY_PAGE, presence=None):
    with open_ledger(path) as db:
        # Use one snapshot so the counts and tables agree during concurrent delivery.
        db.execute("BEGIN")
        counts = dict(db.execute(REQUESTS + "SELECT state, count(*) FROM observed GROUP BY state"))
        runs = [dict(row) for row in db.execute("""
            SELECT w.id, w.phase, w.created, w.platform_id, w.owner IS NOT NULL AS has_helper,
                   count(r.id) AS requests, count(a.request) AS replies, max(a.saved) AS last_reply
            FROM runs w LEFT JOIN requests r ON r.wake = w.id LEFT JOIN results a ON a.request = r.id
            GROUP BY w.id ORDER BY w.created DESC, w.id
        """)]
        selected = next((run for run in runs if run["id"] == wake), None) if wake else next(iter(runs), None)
        history = []
        if selected:
            # Ledgers predating wait_policy used ten-minute windows in the deployed bridge.
            policy = (600, 600)
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wait_policy'").fetchone():
                policy = db.execute("SELECT delivery_seconds,reply_seconds FROM wait_policy WHERE singleton=1").fetchone() or policy
            history = [dict(row) for row in db.execute(REQUESTS + """
                , messages AS (
                    SELECT r.id, 'muse' AS side, r.submitted AS at, r.body AS text, r.reply_to,
                           o.state, o.wait_end, NULL AS kind, NULL AS delivered,
                           CASE WHEN o.state IN ('queued','claimed') AND :phase != 'active' THEN
                               CASE WHEN r.accepted IS NULL AND r.submitted+:delivery <= :now THEN 'delivery_due'
                                    WHEN coalesce(r.check_after,r.accepted+:reply) <= :now THEN 'reply_due' END
                           END AS wait_window
                    FROM requests r JOIN observed o ON o.id = r.id WHERE r.wake = :wake
                    UNION ALL
                    SELECT r.id, 'grok', a.saved, a.body, r.id, NULL, NULL, a.kind, r.delivered,NULL
                    FROM requests r JOIN results a ON a.request = r.id WHERE r.wake = :wake
                )
                SELECT * FROM messages ORDER BY at DESC, side ASC, id DESC LIMIT :limit
            """, {"wake": selected["id"], "phase": selected["phase"], "limit": limit,
                  "now": now, "delivery": policy[0], "reply": policy[1]})]
            annotate_dot_history(path, db, history)

        waiting = []
        if presence:
            for item in presence["waits"]:
                if not 0 <= now - item["seen"] < presence["muse_window"]:
                    continue
                row = db.execute("SELECT id, wake, body FROM requests WHERE id = ?", (item["request"],)).fetchone()
                if row:
                    waiting.append({**dict(row), "since": item["since"], "seen": item["seen"],
                                    "identified": item["identified"]})
        waiting.sort(key=lambda item: (item["since"], item["id"]))
        return {"counts": counts, "waiting": waiting, "runs": runs, "selected": selected,
                "messages": list(reversed(history)), "monitoring": presence is not None}


def route_binding(db):
    try:
        row = db.execute("SELECT name FROM route_binding WHERE slot=1").fetchone()
        binding = json.loads(row["name"]) if row else None
    except (sqlite3.Error, TypeError, ValueError):
        return None
    return binding if isinstance(binding, list) and len(binding) == 3 else None


def annotate_dot_history(path, legacy, history):
    submitted = {row["id"]: row for row in history if row["side"] == "muse"}
    if not submitted:
        return
    try:
        with open_ledger(Path(f"{path.expanduser()}.routes")) as routed:
            routed.execute("BEGIN")
            binding = route_binding(routed)
            if binding is None:
                return
            legacy_binding = legacy.execute("SELECT chat, bot FROM binding WHERE singleton=1").fetchone()
            if legacy_binding is None or list(legacy_binding) != binding[:2]:
                return
            matched = {}
            request_ids = list(submitted)
            # A large history page may exceed SQLite's variable limit.
            for start in range(0, len(request_ids), 500):
                batch = request_ids[start:start + 500]
                placeholders = ",".join("?" for _ in batch)
                matches = routed.execute(f"""
                    SELECT grok_id, source FROM route_requests
                    WHERE source!='muse' AND target='grok'
                        AND state IN ('handoff','forwarded','answered','expired','delivery_failed')
                        AND grok_id IN ({placeholders})
                """, batch)
                for row in matches:
                    matched[row["grok_id"]] = row["source"]
    except (OSError, sqlite3.Error):
        return
    for request_id, source in matched.items():
        submitted[request_id]["source"] = source


def route_queues(path, now):
    queues = {target: {"queued": 0, "oldest_seconds": None} for target in ("dot", "grok")}
    with open_ledger(path) as db:
        db.execute("BEGIN")
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        req_cols = {row[1] for row in db.execute("PRAGMA table_info(route_requests)")}
        if "grok_cli_delivery" in req_cols:
            rows = db.execute("""
                SELECT target, count(*) AS queued, min(created) AS oldest
                FROM route_requests
                WHERE ((target='dot' AND state IN ('queued','handoff'))
                       OR (target='grok' AND grok_cli_delivery=0 AND state IN ('queued','handoff')))
                  AND deadline>?
                GROUP BY target
            """, (now,))
        else:
            rows = db.execute("""
                SELECT target, count(*) AS queued, min(created) AS oldest
                FROM route_requests
                WHERE target IN ('dot','grok') AND state IN ('queued','handoff') AND deadline>?
                GROUP BY target
            """, (now,))
        for row in rows:
            queues[row["target"]] = {"queued": row["queued"], "oldest_seconds": max(0, int(now - row["oldest"]))}
        if "dot_outbox" in tables:
            dot_box = db.execute("""
                SELECT count(*) AS queued, min(created) AS oldest
                FROM dot_outbox
                WHERE (delivery_state='queued' AND deadline>?)
                   OR (delivery_state='sending' AND (deadline>? OR next_attempt>?))
            """, (now, now, now)).fetchone()
            if dot_box and dot_box["queued"]:
                existing = queues["dot"]
                box_age = max(0, int(now - dot_box["oldest"]))
                oldest = box_age if existing["oldest_seconds"] is None else max(existing["oldest_seconds"], box_age)
                queues["dot"] = {"queued": existing["queued"] + dot_box["queued"], "oldest_seconds": oldest}
        if "grok_cli_status" in tables and "grok_outbox" in tables:
            status_cols = {row[1] for row in db.execute("PRAGMA table_info(grok_cli_status)")}
            if "enabled" in status_cols:
                cli_row = db.execute("SELECT enabled FROM grok_cli_status WHERE slot=1").fetchone()
                if cli_row and cli_row["enabled"] == 1:
                    box = db.execute("""
                        SELECT count(*) AS queued, min(created) AS oldest
                        FROM grok_outbox
                        WHERE (state IN ('queued','uncertain') AND deadline>?)
                           OR (state='sending' AND (deadline>? OR next_attempt>?))
                    """, (now, now, now)).fetchone()
                    if box and box["queued"]:
                        existing = queues["grok"]
                        box_age = max(0, int(now - box["oldest"]))
                        if existing["oldest_seconds"] is None:
                            oldest = box_age
                        else:
                            oldest = max(existing["oldest_seconds"], box_age)
                        queues["grok"] = {"queued": existing["queued"] + box["queued"], "oldest_seconds": oldest}
        binding = route_binding(db)
        owner = binding[2] if binding else None
    return queues, owner if isinstance(owner, str) and DOT_OWNER.fullmatch(owner) else None


def _official_openai_callback(url):
    # Keep self-contained so standalone script and `ssh ... python3 -` execution need no package imports.
    if (not isinstance(url, str) or len(url) > 4096
            or any(not 33 <= ord(char) <= 126 for char in url)
            or "#" in url or "\\" in url):
        return False
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
    except ValueError:
        return False
    return (parsed.scheme == "https" and host == "connectors.api.openai.com"
            and parsed.netloc.lower() in (host, f"{host}:443"))


DOT_EVENTS = ("bridge.request.created", "bridge.request.answered")


def dot_subscription(path, now, owner):
    with open_ledger(path) as db:
        db.execute("BEGIN")
        cols = {row[1] for row in db.execute("PRAGMA table_info(dot_subscription)")}
        if "event" in cols:
            if owner is None:
                any_row = db.execute("SELECT 1 FROM dot_subscription LIMIT 1").fetchone()
                if any_row is not None:
                    # A lease from another bridge must not count as this Dot being online.
                    return None
                rows = {}
            else:
                rows = {
                    row["event"]: row
                    for row in db.execute(
                        "SELECT event, expires, url FROM dot_subscription WHERE owner=?",
                        (owner,),
                    )
                }
        else:
            row = db.execute("""SELECT expires, url FROM dot_subscription
                WHERE slot=1 AND (? IS NULL OR owner=?)""", (owner, owner)).fetchone()
            if row is not None and owner is None:
                return None
            rows = {"bridge.request.created": row} if row is not None else {}

    events = {}
    for event_name in DOT_EVENTS:
        row = rows.get(event_name)
        if row is None:
            events[event_name] = {"subscribed": False, "expires_at": None}
        else:
            expires = row["expires"]
            official = _official_openai_callback(row["url"])
            events[event_name] = {
                "subscribed": expires > now and official,
                "expires_at": datetime.fromtimestamp(expires, timezone.utc).isoformat(),
            }
    primary = events["bridge.request.created"]
    return {
        "subscribed": primary["subscribed"],
        "expires_at": primary["expires_at"],
        "events": events,
    }


DEFAULT_MUSE_SOCKET = Path("/run/musegadget/musegadget.sock")


def _probe_muse_socket(socket_path):
    # Keep self-contained so remote `ssh ... python3 -` execution does not need package imports.
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            sock.connect(str(socket_path))
            sock.sendall(b'{"op":"muse_name"}\n')
            with sock.makefile("rb") as stream:
                line = stream.readline(65537)
        if not line or len(line) > 65536:
            raise ValueError("invalid_socket_response")
        reply = json.loads(line.decode("utf-8"))
        if not isinstance(reply, dict):
            raise ValueError("invalid_socket_response")
    except (OSError, ValueError) as exc:
        return {"connected": False, "muse_name": None, "error": type(exc).__name__}
    if reply.get("ok") is True:
        name = reply.get("muse_name")
        return {"connected": True, "muse_name": name if isinstance(name, str) else None, "error": None}
    error = re.sub(r"[\x00-\x1f\x7f]+", " ", str(reply.get("error") or "unavailable")).strip()[:120]
    return {"connected": False, "muse_name": None, "error": error or "unavailable"}


def muse_gadget_status(routes_path, now, *, muse_socket=None):
    queued = 0
    oldest_seconds = None
    last_error = None
    last_error_at = None
    last_delivered_at = None
    has_store_activity = False
    routes_readable = False
    stored_enabled = None
    stored_socket = None
    try:
        with open_ledger(routes_path) as db:
            db.execute("BEGIN")
            routes_readable = True
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "muse_outbox" in tables:
                total = db.execute("SELECT count(*) FROM muse_outbox").fetchone()[0]
                if total:
                    has_store_activity = True
                row = db.execute("""SELECT count(*) AS queued, min(created) AS oldest
                    FROM muse_outbox
                    WHERE (state='queued' AND deadline>?)
                       OR (state='sending' AND (deadline>? OR next_attempt>?))""", (now, now, now)).fetchone()
                queued = row["queued"]
                if row["oldest"] is not None:
                    oldest_seconds = max(0, int(now - row["oldest"]))
            if "muse_status" in tables:
                cols = {row[1] for row in db.execute("PRAGMA table_info(muse_status)")}
                select_cols = ["last_error", "last_error_at", "last_delivered_at"]
                if "enabled" in cols:
                    select_cols.append("enabled")
                if "socket_path" in cols:
                    select_cols.append("socket_path")
                status = db.execute(
                    f"SELECT {', '.join(select_cols)} FROM muse_status WHERE slot=1"
                ).fetchone()
                if status is not None:
                    last_error = status["last_error"]
                    last_error_at = status["last_error_at"]
                    last_delivered_at = status["last_delivered_at"]
                    if "enabled" in cols:
                        stored_enabled = status["enabled"]
                    if "socket_path" in cols and isinstance(status["socket_path"], str) and status["socket_path"]:
                        stored_socket = status["socket_path"]
                    if any(value is not None for value in (last_error, last_error_at, last_delivered_at)):
                        has_store_activity = True
    except (OSError, sqlite3.Error, OverflowError, TypeError, ValueError):
        pass
    if muse_socket is None:
        if stored_enabled == 0:
            return None
        if stored_enabled is None and not routes_readable:
            return None
    socket_path = Path(muse_socket) if muse_socket is not None else (
        Path(stored_socket) if stored_socket else DEFAULT_MUSE_SOCKET
    )
    socket_probe_error = None
    try:
        socket_present = socket_path.exists()
    except OSError as exc:
        socket_present = False
        socket_probe_error = type(exc).__name__
    if muse_socket is None and stored_enabled != 1 and not socket_present and not has_store_activity:
        return None
    if socket_present:
        live = _probe_muse_socket(socket_path)
    else:
        live = {"connected": False, "muse_name": None, "error": socket_probe_error or "socket_missing"}
    return {
        "connected": bool(live.get("connected")),
        "muse_name": live.get("muse_name"),
        "error": live.get("error"),
        "queued": queued,
        "oldest_seconds": oldest_seconds,
        "last_error": last_error,
        "last_error_at": last_error_at,
        "last_delivered_at": last_delivered_at,
    }


def grok_cli_status(routes_path, now, *, service=None):
    queued = 0
    uncertain = 0
    oldest_seconds = None
    last_error = None
    last_error_at = None
    last_delivered_at = None
    stored_enabled = None
    probe_connected = None
    probe_bot_name = None
    probe_error = None
    probe_at = None
    try:
        with open_ledger(routes_path) as db:
            db.execute("BEGIN")
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "grok_cli_status" not in tables:
                return None
            cols = {row[1] for row in db.execute("PRAGMA table_info(grok_cli_status)")}
            if "enabled" not in cols:
                return None
            select_cols = [
                col for col in (
                    "enabled", "last_error", "last_error_at", "last_delivered_at",
                    "probe_connected", "probe_bot_name", "probe_error", "probe_at",
                )
                if col in cols
            ]
            status = db.execute(f"SELECT {', '.join(select_cols)} FROM grok_cli_status WHERE slot=1").fetchone()
            if status is None or status["enabled"] != 1:
                return None
            stored_enabled = status["enabled"]
            last_error = status["last_error"] if "last_error" in cols else None
            last_error_at = status["last_error_at"] if "last_error_at" in cols else None
            last_delivered_at = status["last_delivered_at"] if "last_delivered_at" in cols else None
            probe_connected = status["probe_connected"] if "probe_connected" in cols else None
            probe_bot_name = status["probe_bot_name"] if "probe_bot_name" in cols else None
            probe_error = status["probe_error"] if "probe_error" in cols else None
            probe_at = status["probe_at"] if "probe_at" in cols else None
            if "grok_outbox" in tables:
                row = db.execute("""SELECT
                        sum(CASE WHEN state IN ('queued','sending') THEN 1 ELSE 0 END) AS queued,
                        sum(CASE WHEN state='uncertain' THEN 1 ELSE 0 END) AS uncertain,
                        min(created) AS oldest
                    FROM grok_outbox
                    WHERE (state IN ('queued','uncertain') AND deadline>?)
                       OR (state='sending' AND (deadline>? OR next_attempt>?))""", (now, now, now)).fetchone()
                queued = row["queued"] or 0
                uncertain = row["uncertain"] or 0
                if row["oldest"] is not None:
                    oldest_seconds = max(0, int(now - row["oldest"]))
    except (OSError, sqlite3.Error, OverflowError, TypeError, ValueError):
        return None
    if stored_enabled != 1:
        return None
    service_inactive = isinstance(service, dict) and service.get("state") not in (None, "active")
    if service_inactive:
        connected = False
        error = "service_inactive"
    elif probe_at is None:
        connected = False
        error = probe_error or "probe_pending"
    elif now - probe_at > GROK_CLI_PROBE_STALE_SECONDS or now - probe_at < -GROK_CLI_PROBE_STALE_SECONDS:
        connected = False
        error = "probe_stale"
    else:
        connected = bool(probe_connected)
        error = None if connected else (probe_error or "unavailable")
    return {
        "connected": connected,
        "bot_name": probe_bot_name if isinstance(probe_bot_name, str) and probe_bot_name else None,
        "error": error,
        "queued": queued,
        "uncertain": uncertain,
        "oldest_seconds": oldest_seconds,
        "last_error": last_error,
        "last_error_at": last_error_at,
        "last_delivered_at": last_delivered_at,
        "probe_at": probe_at,
    }


def files_status(database, routes_path, now):
    files_path = Path(f"{database}.files")
    try:
        if not files_path.exists():
            return None
        with open_ledger(files_path) as db:
            db.execute("BEGIN")
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "files" not in tables:
                return None
            if "file_binding" in tables:
                fb_row = db.execute("SELECT name FROM file_binding WHERE slot=1").fetchone()
                file_binding = json.loads(fb_row["name"]) if fb_row else None
                if routes_path.exists():
                    with open_ledger(routes_path) as rdb:
                        rdb.execute("BEGIN")
                        expected_binding = route_binding(rdb)
                    if expected_binding is not None and file_binding != expected_binding:
                        return None
            row = db.execute(
                """SELECT count(*) AS count, coalesce(sum(size_bytes), 0) AS total_bytes,
                          sum(CASE WHEN created>=? THEN 1 ELSE 0 END) AS recent_24h
                   FROM files WHERE state='ready' AND expires_at>?""",
                (now - 86400, now),
            ).fetchone()
        return {
            "enabled": True,
            "count": int(row["count"] or 0),
            "total_bytes": int(row["total_bytes"] or 0),
            "recent_24h": int(row["recent_24h"] or 0),
        }
    except (OSError, sqlite3.Error, OverflowError, TypeError, ValueError):
        return None


def routing_status(database, now, *, muse_socket=None, service=None):
    database = database.expanduser()
    routes_path = Path(f"{database}.routes")
    try:
        queues, owner = route_queues(routes_path, now)
    except (OSError, sqlite3.Error, OverflowError, TypeError, ValueError):
        queues = owner = None
    try:
        dot = dot_subscription(Path(f"{database}.dot"), now, owner)
    except (OSError, sqlite3.Error, OverflowError, TypeError, ValueError):
        dot = None
    try:
        muse = muse_gadget_status(routes_path, now, muse_socket=muse_socket)
    except (OSError, sqlite3.Error, OverflowError, TypeError, ValueError):
        muse = None
    try:
        grok_cli = grok_cli_status(routes_path, now, service=service)
    except (OSError, sqlite3.Error, OverflowError, TypeError, ValueError):
        grok_cli = None
    files = files_status(database, routes_path, now)
    if queues is None and dot is None and muse is None and grok_cli is None and files is None:
        return None
    result = {"queues": queues, "dot": dot}
    if muse is not None:
        result["muse_gadget"] = muse
    if grok_cli is not None:
        result["grok_cli"] = grok_cli
    if files is not None:
        result["files"] = files
    return result


def request_detail(path, request_id):
    with open_ledger(path) as db:
        row = db.execute("""
            SELECT r.body AS request, a.kind, a.body AS result
            FROM requests r LEFT JOIN results a ON a.request = r.id
            WHERE r.id = ?
        """, (request_id,)).fetchone()
        return dict(row) if row else None


def recent_events():
    raw = command("journalctl", "--user", "-u", SERVICE, "-n", "120", "-r", "--no-pager",
                  "-o", "json", "--output-fields=MESSAGE")
    events = []
    for line in raw.splitlines():
        row = json.loads(line)
        message = row.get("MESSAGE")
        match = EVENT.search(message) if isinstance(message, str) else None
        if match:
            # Only send recognized event types and timestamps, never raw log lines.
            events.append({"at": int(row["__REALTIME_TIMESTAMP"]) / 1_000_000,
                           "kind": match[1]})
            if len(events) == 10:
                break
    return events


def read_presence(database, service):
    if not service or service["state"] != "active" or not service["pid"]:
        return None
    try:
        data = json.loads(Path(f"{database.expanduser()}.presence.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(data, dict) and data.get("pid") == service["pid"] and {
        "waits", "helpers", "muse_window", "helper_window"
    } <= data.keys():
        return data
    return None


def read_metadata():
    data = {"errors": {}}
    for key, read in (("service", service_status), ("events", recent_events)):
        try:
            data[key] = read()
        except (subprocess.SubprocessError, OSError, sqlite3.Error, ValueError, KeyError):
            data["errors"][key] = "unavailable"
            data[key] = None
    return data


def snapshot(wake=None, limit=HISTORY_PAGE, *, database=DEFAULT_DATABASE, metadata=None, muse_socket=None):
    metadata = read_metadata() if metadata is None else metadata
    data = {**metadata, "errors": metadata["errors"].copy()}
    presence = read_presence(database, data["service"])
    now = time.time()
    data["at"] = now
    try:
        data["ledger"] = ledger_status(database, now, wake=wake, limit=limit, presence=presence)
    except (OSError, sqlite3.Error):
        data["ledger"] = None
        data["errors"]["ledger"] = "unavailable"
    data["routing"] = routing_status(database, now, muse_socket=muse_socket, service=data["service"])
    data["helpers"] = presence["helpers"] if presence else None
    data["helper_window"] = presence["helper_window"] if presence else None
    return data


def public_health(url):
    if url is None:
        return None
    start = time.monotonic()
    try:
        with urlopen(url, timeout=4) as response:
            ready = response.status == 200 and json.loads(response.read(1024)) == {"state": "ready"}
        return {"state": "ready" if ready else "unexpected",
                "ms": round((time.monotonic() - start) * 1000)}
    except (OSError, ValueError):
        return {"state": "unreachable", "ms": None}


def make_server(port, target, *, listen="127.0.0.1", database=DEFAULT_DATABASE, health_url=None, muse_socket=None):
    address = IPv4Address(listen)
    if listen != "127.0.0.1" and (target is not None or address not in TAILNET):
        raise ValueError("non-loopback access requires a Tailscale address and --local")
    source = Path(__file__).read_text(encoding="utf-8") if target is not None else None
    page = Path(__file__).with_name("dashboard.html").read_bytes()
    lock = threading.Lock()
    last_at, last_key, last = 0, None, None
    metadata_at, metadata, health = 0, None, None

    def read_remote(*args):
        # SSH passes the remote command through a shell. Preserve spaces and literal tildes.
        remote_args = ["python3", "-", "--database", str(database)]
        if muse_socket is not None:
            remote_args += ["--muse-socket", str(muse_socket)]
        remote_args.extend(args)
        remote_command = shlex.join(remote_args)
        raw = command("ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                      "-o", "StrictHostKeyChecking=yes", "--", target, remote_command,
                      timeout=12, input=source)
        return json.loads(raw)

    def collect(wake, limit):
        nonlocal last_at, last_key, last, metadata_at, metadata, health
        with lock:
            # Reuse the snapshot for simultaneous refreshes and sample slower probes separately.
            if last is not None and last_key == (wake, limit) and time.monotonic() - last_at < 2:
                return last
            if target is None:
                if metadata is None or time.monotonic() - metadata_at >= METADATA_SECONDS:
                    metadata, health = read_metadata(), public_health(health_url)
                    metadata_at = time.monotonic()
                remote = snapshot(wake, limit, database=database, metadata=metadata, muse_socket=muse_socket)
            else:
                try:
                    options = ["--snapshot", "--limit", str(limit)]
                    if wake:
                        options += ["--wake", wake]
                    remote = read_remote(*options)
                except (subprocess.SubprocessError, OSError, ValueError):
                    remote = None
                health = public_health(health_url)
            data = {"remote": remote, "health": health, "checked_at": time.time()}
            last = json.dumps(data, ensure_ascii=False).encode("utf-8")
            last_key = (wake, limit)
            last_at = time.monotonic()
            return last

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            # Use the configured address to reject requests from a rebound domain.
            if self.headers.get("Host") != f"{listen}:{self.server.server_port}":
                return self.send_error(403)
            if self.path == "/":
                media, body = "text/html; charset=utf-8", page
            elif urlsplit(self.path).path == "/api/status":
                return self.respond_status()
            elif self.path.startswith("/api/requests/"):
                return self.respond_detail(self.path.removeprefix("/api/requests/"))
            else:
                return self.respond(404, "text/plain; charset=utf-8", b"Not found")
            self.respond(200, media, body)

        def respond_status(self):
            media = "application/json; charset=utf-8"
            if self.headers.get("X-GB-Muse") != "1":
                return self.respond(403, media, b'{"error":"forbidden"}')
            params = parse_qs(urlsplit(self.path).query)
            wake = params.get("wake", [None])[0]
            limit = params.get("limit", [str(HISTORY_PAGE)])[0]
            if ((wake and not REQUEST_ID.fullmatch(wake)) or not re.fullmatch(r"[1-9][0-9]{0,5}", limit)):
                return self.respond(400, media, b'{"error":"invalid_query"}')
            self.respond(200, media, collect(wake, int(limit)))

        def respond_detail(self, request_id):
            media = "application/json; charset=utf-8"
            # Cross-origin pages cannot send this header without CORS permission.
            if self.headers.get("X-GB-Muse") != "1":
                return self.respond(403, media, b'{"error":"forbidden"}')
            if not REQUEST_ID.fullmatch(request_id):
                return self.respond(404, media, b'{"error":"not_found"}')
            try:
                detail = (request_detail(database, request_id) if target is None
                          else read_remote("--request-detail", request_id))
            except (subprocess.SubprocessError, OSError, ValueError, sqlite3.Error):
                return self.respond(503, media, b'{"error":"unavailable"}')
            if detail is None:
                return self.respond(404, media, b'{"error":"not_found"}')
            self.respond(200, media, json.dumps(detail, ensure_ascii=False).encode("utf-8"))

        def respond(self, status, media, body):
            try:
                self.send_response(status)
                self.send_header("Content-Type", media)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; "
                                 "style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                pass

    class Server(ThreadingHTTPServer):
        def get_request(self):
            client, peer = super().get_request()
            client.settimeout(10)
            return client, peer

        def verify_request(self, request, peer):
            return listen == "127.0.0.1" or IPv4Address(peer[0]) in TAILNET

    return Server((listen, port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--listen", default="127.0.0.1", help="listen address (loopback or Tailscale IPv4)")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--ssh", help="SSH destination for reading a remote ledger")
    source.add_argument("--local", action="store_true", help="read the ledger on this machine")
    parser.add_argument("--database", type=Path, default=DEFAULT_DATABASE,
                        help="ledger path on the machine running the bridge")
    parser.add_argument("--health-url", help="optional URL of the bridge health endpoint")
    parser.add_argument("--muse-socket", type=Path, help="optional override path for musegadget.sock")
    remote = parser.add_mutually_exclusive_group()
    remote.add_argument("--snapshot", action="store_true", help=argparse.SUPPRESS)
    remote.add_argument("--request-detail", help=argparse.SUPPRESS)
    parser.add_argument("--wake", help=argparse.SUPPRESS)
    parser.add_argument("--limit", type=int, default=HISTORY_PAGE, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.snapshot:
        print(json.dumps(snapshot(args.wake, args.limit, database=args.database, muse_socket=args.muse_socket)))
        return
    if args.request_detail is not None:
        if not REQUEST_ID.fullmatch(args.request_detail):
            parser.error("invalid request ID")
        try:
            print(json.dumps(request_detail(args.database, args.request_detail)))
        except sqlite3.Error:
            parser.exit(1, "ledger unavailable\n")
        return
    try:
        server = make_server(args.port, args.ssh, listen=args.listen, database=args.database,
                             health_url=args.health_url, muse_socket=args.muse_socket)
    except ValueError as exc:
        parser.error(str(exc))
    with server:
        print(f"http://{args.listen}:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
