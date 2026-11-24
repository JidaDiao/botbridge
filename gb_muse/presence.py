"""Private, best-effort observations of authenticated bridge traffic."""

import json
import logging
import os
from pathlib import Path
import tempfile
import threading
import time


MUSE_WINDOW = 30
HELPER_WINDOW = 35
RENEW_INTERVAL = 5
PENDING = {"queued", "waiting"}
LOG = logging.getLogger("gb_muse")


class Presence:
    def __init__(self, database, now=time.time):
        self.path = Path(f"{database}.presence.json")
        self.now = now
        self.lock = threading.Lock()
        self.waits = {}
        self.ended = {}
        self.helpers = {}
        self.write_failed = False
        self.publish()

    def publish(self):
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=self.path.parent, delete=False) as stream:
                tmp = Path(stream.name)
                json.dump({"pid": os.getpid(), "waits": list(self.waits.values()),
                           "helpers": self.helpers, "muse_window": MUSE_WINDOW,
                           "helper_window": HELPER_WINDOW}, stream)
            tmp.replace(self.path)
            self.write_failed = False
        except OSError:
            if not self.write_failed:
                LOG.warning("presence_write_unavailable")
                self.write_failed = True
        finally:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass

    def muse(self, request, wait_id, state):
        key = (request, wait_id)
        with self.lock:
            now = self.now()
            self.ended = {key: seen for key, seen in self.ended.items() if now - seen < 90}
            if state not in PENDING:
                if wait_id is not None:
                    self.ended[key] = now
                if self.waits.pop(key, None) is not None:
                    self.publish()
                return
            if now - self.ended.get(key, float("-inf")) < 90:
                return
            previous = self.waits.get(key)
            if previous and now - previous["seen"] < RENEW_INTERVAL:
                return
            self.waits = {key: value for key, value in self.waits.items() if now - value["seen"] < MUSE_WINDOW}
            self.waits[key] = {"request": request, "identified": wait_id is not None, "seen": now,
                               "since": previous["since"] if previous and now - previous["seen"] < MUSE_WINDOW else now}
            self.publish()

    def helper(self, wake, action):
        with self.lock:
            now = self.now()
            previous = self.helpers.get(wake)
            if previous and previous["action"] == action and now - previous["seen"] < RENEW_INTERVAL:
                return
            self.helpers = {key: value for key, value in self.helpers.items() if now - value["seen"] < 86400}
            self.helpers[wake] = {"seen": now, "action": action}
            self.publish()
