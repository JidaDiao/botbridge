"""Observe scoped status metadata through the paired Muse Gadget service."""

import argparse
import asyncio
import json
from pathlib import Path
import re
import time


DEFAULT_SOCKET = Path("/run/musegadget/musegadget.sock")
SESSION_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
MAX_RECORD = 2 * 1024 * 1024
STATUS_CODES = {
    "agent.status": ("activity_code", frozenset({
        "working", "responding", "idle", "online", "thinking", "researching",
        "planning", "listening", "speaking", "processing", "generating", "executing",
    })),
    "task.status": ("status", frozenset({
        "running", "idle", "completed", "failed", "errored", "cancelled", "canceled",
    })),
}


def status_metadata(record, session_id):
    event = record.get("event")
    if record.get("type") != "chat_event" or not isinstance(event, dict) or event.get("type") != "event":
        return None
    name, payload = event.get("event"), event.get("payload")
    if not isinstance(name, str) or name not in STATUS_CODES or not isinstance(payload, dict):
        return None
    ids = [value for value in (payload.get("session_id"), event.get("session_id")) if value is not None]
    scope = "matched" if ids and all(value == session_id for value in ids) else "other" if ids else "missing"
    field, allowed = STATUS_CODES[name]
    code = payload.get(field)
    return {"type": "status_event", "event": name, "scope": scope,
            "code": code if isinstance(code, str) and code in allowed else "other",
            "received_at": time.time()}


async def probe(path, session_id, seconds, emit):
    if not SESSION_ID.fullmatch(session_id):
        raise ValueError("invalid_side_chat_id")
    ready = False
    writer = None
    deadline = asyncio.get_running_loop().time() + seconds
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(path), limit=MAX_RECORD), seconds
        )
        writer.write(json.dumps({"op": "subscribe_chat", "session_id": session_id}).encode() + b"\n")
        await asyncio.wait_for(writer.drain(), max(0, deadline - asyncio.get_running_loop().time()))
        while True:
            line = await asyncio.wait_for(reader.readline(), max(0, deadline - asyncio.get_running_loop().time()))
            if not line:
                return "disconnected"
            record = json.loads(line)
            if not isinstance(record, dict):
                return "invalid_stream"
            if record.get("type") == "error" or record.get("ok") is False:
                return "subscription_error"
            if not ready:
                if record.get("type") != "ready":
                    return "invalid_stream"
                ready = True
                emit({"type": "ready"})
                continue
            event = status_metadata(record, session_id)
            if event:
                emit(event)
    except asyncio.TimeoutError:
        return "window_complete" if ready else "subscription_timeout"
    except FileNotFoundError:
        return "socket_missing"
    except PermissionError:
        return "socket_permission_denied"
    except ValueError:
        return "invalid_stream"
    except OSError:
        return "disconnected" if ready else "socket_unavailable"
    finally:
        if writer:
            writer.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", type=Path, default=DEFAULT_SOCKET)
    parser.add_argument("--session-id", required=True)
    parser.add_argument("--seconds", type=int, default=45)
    args = parser.parse_args()
    if not SESSION_ID.fullmatch(args.session_id) or not 1 <= args.seconds <= 120:
        parser.error("use an exact side chat ID and a duration between 1 and 120 seconds")

    def emit(record):
        print(json.dumps(record), flush=True)

    outcome = asyncio.run(probe(args.socket, args.session_id, args.seconds, emit))
    emit({"type": "outcome", "outcome": outcome})
    return 0 if outcome == "window_complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
