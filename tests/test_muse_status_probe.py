import asyncio
import json
from pathlib import Path
import tempfile
import unittest

from gb_muse.muse_status_probe import probe


class MuseStatusProbeTest(unittest.IsolatedAsyncioTestCase):
    async def test_subscribes_without_sending_and_prints_no_chat_text(self):
        session = "target-side-chat"
        lines = []

        def record(name, payload, scope=None):
            event = {"type": "event", "event": name, "payload": payload}
            if scope:
                event["session_id"] = scope
            return {"type": "chat_event", "event": event}

        async def handle(reader, writer):
            lines.append(json.loads(await reader.readline()))
            replies = (
                {"type": "ready"},
                record("message.assistant", {"text": "private transcript"}, session),
                record("agent.status", {"activity_code": "idle", "activity_text": "private label"}, session),
                record("task.status", {"status": "completed", "session_id": "different-chat"}, session),
                record("agent.status", {"activity_code": "private unrecognised text"}),
            )
            writer.writelines(json.dumps(item).encode() + b"\n" for item in replies)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "chat.sock"
            observed = []
            async with await asyncio.start_unix_server(handle, str(path)):
                self.assertEqual(await probe(path, session, 1, observed.append), "disconnected")
        self.assertEqual(lines, [{"op": "subscribe_chat", "session_id": session}])
        self.assertEqual(observed[0], {"type": "ready"})
        self.assertEqual([(o["scope"], o["code"]) for o in observed[1:]],
                         [("matched", "idle"), ("other", "completed"), ("missing", "other")])
        self.assertNotIn("private", json.dumps(observed))

    async def test_silence_after_ready_emits_no_status(self):
        closed = asyncio.Event()

        async def handle(reader, writer):
            await reader.readline()
            writer.write(b'{"type":"ready"}\n')
            await writer.drain()
            await reader.read()
            writer.close()
            await writer.wait_closed()
            closed.set()

        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "chat.sock"
            observed = []
            async with await asyncio.start_unix_server(handle, str(path)):
                self.assertEqual(await probe(path, "target", 0.1, observed.append), "window_complete")
                await asyncio.wait_for(closed.wait(), 1)
        self.assertEqual(observed, [{"type": "ready"}])

    async def test_missing_service_reports_absence(self):
        with tempfile.TemporaryDirectory() as root:
            observed = []
            self.assertEqual(await probe(Path(root) / "absent.sock", "target", 1, observed.append),
                             "socket_missing")
        self.assertEqual(observed, [])
