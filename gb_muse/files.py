"""Durable file storage and slicing for Botbridge multi-agent transfers."""

import base64
from contextlib import closing
import hashlib
import json
import logging
import mimetypes
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time

from .ledger import Rejected


LOG = logging.getLogger("gb_muse.files")
ID = re.compile(r"[0-9a-f]{32}")
SHA256 = re.compile(r"[0-9a-f]{64}")
MIME_RE = re.compile(r"[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")
VALID_AGENTS = ("muse", "grok", "dot")
IMAGE_MIME_TYPES = ("image/jpeg", "image/png", "image/gif", "image/webp")
EXTRA_EXTENSION_MIMES = {
    ".json": "application/json",
    ".md": "text/markdown",
    ".markdown": "text/markdown",
    ".txt": "text/plain",
    ".csv": "text/csv",
    ".log": "text/plain",
    ".py": "text/x-python",
    ".sh": "text/x-shellscript",
    ".yaml": "text/yaml",
    ".yml": "text/yaml",
    ".toml": "application/toml",
    ".xml": "application/xml",
    ".html": "text/html",
    ".css": "text/css",
    ".js": "text/javascript",
    ".ts": "text/plain",
    ".webp": "image/webp",
}
BINARY_MIME_EXACT = {
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-7z-compressed",
    "application/x-rar-compressed",
    "application/octet-stream",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}

DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024
DEFAULT_TTL_SECONDS = 7 * 24 * 3600
DEFAULT_UPLOAD_TTL_SECONDS = 3600
DEFAULT_CHUNK_SIZE = 512 * 1024
MAX_ATTACHMENTS = 8
MAX_INLINE_IMAGE_BYTES = 2 * 1024 * 1024
MAX_MCP_INLINE_UPLOAD_BYTES = 128 * 1024
MAX_MCP_READ_BYTES = 64 * 1024
STREAM_BLOCK_BYTES = 64 * 1024
CLEANUP_INTERVAL_SECONDS = 60.0

SCHEMA = """
CREATE TABLE IF NOT EXISTS file_binding (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    uploader TEXT NOT NULL,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    is_text INTEGER NOT NULL DEFAULT 0,
    is_image INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'ready',
    upload_id TEXT,
    created REAL NOT NULL,
    expires_at REAL NOT NULL,
    deleted_at REAL,
    UNIQUE(uploader, upload_id)
);
CREATE INDEX IF NOT EXISTS files_expires ON files (state, expires_at);
CREATE INDEX IF NOT EXISTS files_created ON files (state, created DESC);
CREATE TABLE IF NOT EXISTS file_uploads (
    id TEXT PRIMARY KEY,
    uploader TEXT NOT NULL,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    total_size INTEGER,
    expected_sha256 TEXT,
    uploaded_bytes INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'open',
    file_id TEXT,
    created REAL NOT NULL,
    updated REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS file_uploads_expires ON file_uploads (state, expires_at);
"""


def identifier(value):
    return isinstance(value, str) and ID.fullmatch(value) is not None


def sha256_hex(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def decode_utf8_slice(raw, *, offset, total):
    """Decode a UTF-8 byte slice, trimming up to 3 trailing bytes split mid-codepoint."""
    if not raw:
        return "", b""
    eof_raw = offset + len(raw) >= total
    truncated_only = not eof_raw
    for trim in range(0, 4):
        candidate = raw if trim == 0 else raw[:-trim]
        if not candidate:
            break
        try:
            return candidate.decode("utf-8"), candidate
        except UnicodeDecodeError as exc:
            if eof_raw or exc.end != len(candidate) or len(candidate) - exc.start > 3:
                truncated_only = False
                break
            if exc.reason != "unexpected end of data":
                truncated_only = False
    if truncated_only and len(raw) <= 3:
        raise Rejected("max_bytes_too_small", 400)
    raise Rejected("not_valid_utf8", 400)


def _truncate_utf8(text, max_bytes):
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    raw = encoded[:max_bytes]
    while raw:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raw = raw[:-1]
    return ""


def sanitize_filename(value):
    if not isinstance(value, str):
        return "file.bin"
    # Split on both POSIX and Windows separators regardless of host OS.
    parts = [part for part in re.split(r"[/\\]+", value) if part]
    base = parts[-1] if parts else ""
    cleaned = CONTROL_CHARS.sub("", base).strip().lstrip(".")
    if not cleaned or cleaned in (".", ".."):
        return "file.bin"
    if len(cleaned.encode("utf-8")) <= 180:
        return cleaned
    stem, dot, ext = cleaned.rpartition(".")
    if dot and stem and len(ext.encode("utf-8")) <= 24:
        suffix = "." + ext
        budget = 180 - len(suffix.encode("utf-8"))
        prefix = _truncate_utf8(stem, max(1, budget)).rstrip(".")
        return (prefix or "file") + suffix
    return _truncate_utf8(cleaned, 180) or "file.bin"


def sanitize_mime(mime_type, filename):
    if isinstance(mime_type, str):
        candidate = CONTROL_CHARS.sub("", mime_type).split(";", 1)[0].strip().lower()
        if MIME_RE.fullmatch(candidate) and candidate != "application/octet-stream":
            return candidate
    ext = Path(filename).suffix.lower()
    if ext in EXTRA_EXTENSION_MIMES:
        return EXTRA_EXTENSION_MIMES[ext]
    guessed, _ = mimetypes.guess_type(filename)
    if isinstance(guessed, str):
        candidate = guessed.split(";", 1)[0].strip().lower()
        if MIME_RE.fullmatch(candidate):
            return candidate
    return "application/octet-stream"


def _matches_image_magic(head, mime_type):
    if mime_type == "image/png":
        return head.startswith(b"\x89PNG\r\n\x1a\n")
    if mime_type == "image/jpeg":
        return head.startswith(b"\xff\xd8\xff")
    if mime_type == "image/gif":
        return head.startswith((b"GIF87a", b"GIF89a"))
    if mime_type == "image/webp":
        return len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    return False


def _looks_like_text(head, mime_type, size_bytes):
    if size_bytes == 0:
        return True
    if mime_type in BINARY_MIME_EXACT or mime_type.startswith(("image/", "audio/", "video/")):
        return False
    if b"\x00" in head:
        return False
    trimmed = head
    for _ in range(4):
        try:
            trimmed.decode("utf-8")
            return True
        except UnicodeDecodeError as exc:
            # Allow an incomplete multi-byte sequence only at the very end of the 8 KiB probe.
            if exc.end == len(trimmed) and len(trimmed) - exc.start <= 3 and len(head) == 8192:
                trimmed = trimmed[:exc.start]
                continue
            return False
    return False


def _probe_content(path, mime_type, size_bytes):
    with path.open("rb") as handle:
        head = handle.read(8192)
    is_image = bool(size_bytes > 0 and mime_type in IMAGE_MIME_TYPES and _matches_image_magic(head, mime_type))
    is_text = False if is_image else _looks_like_text(head, mime_type, size_bytes)
    return is_text, is_image


def _iter_source(stream_or_bytes, expected_length):
    if isinstance(stream_or_bytes, (bytes, bytearray, memoryview)):
        data = bytes(stream_or_bytes)
        if len(data) != expected_length:
            raise Rejected("invalid_content_length", 400)
        if data:
            yield data
        return
    remaining = expected_length
    while remaining > 0:
        chunk = stream_or_bytes.read(min(STREAM_BLOCK_BYTES, remaining))
        if not chunk:
            raise Rejected("incomplete_request_body", 400)
        remaining -= len(chunk)
        yield chunk


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _unlink_quiet(path):
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        LOG.warning("file_unlink_failed path=%s", path.name)


class FileStore:
    def __init__(
        self,
        database,
        *,
        files_dir=None,
        binding=None,
        now=time.time,
        max_file_bytes=DEFAULT_MAX_FILE_BYTES,
        max_total_bytes=DEFAULT_MAX_TOTAL_BYTES,
        ttl_seconds=DEFAULT_TTL_SECONDS,
        upload_ttl_seconds=DEFAULT_UPLOAD_TTL_SECONDS,
        chunk_size=DEFAULT_CHUNK_SIZE,
        extra_agents=(),
    ):
        self.database = Path(database)
        self.files_dir = Path(files_dir) if files_dir is not None else Path(str(self.database) + ".d")
        self.blobs_dir = self.files_dir / "blobs"
        self.uploads_dir = self.files_dir / "uploads"
        self.tmp_dir = self.files_dir / "tmp"
        self.now = now
        self.max_file_bytes = int(max_file_bytes)
        self.max_total_bytes = int(max_total_bytes)
        self.ttl_seconds = float(ttl_seconds)
        self.upload_ttl_seconds = float(upload_ttl_seconds)
        self.chunk_size = int(chunk_size)
        self.valid_agents = frozenset((*VALID_AGENTS, *extra_agents))
        self._upload_locks_guard = threading.Lock()
        self._upload_locks = {}
        self._last_cleanup = 0.0

        for directory in (self.files_dir, self.blobs_dir, self.uploads_dir, self.tmp_dir):
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, 0o700)

        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            if binding is not None:
                bound = json.dumps(binding, ensure_ascii=False)
                existing = db.execute("SELECT name FROM file_binding WHERE slot=1").fetchone()
                if existing is not None and existing[0] != bound:
                    raise Rejected("file_binding_mismatch")
                db.execute("INSERT OR IGNORE INTO file_binding VALUES (1, ?)", (bound,))
                if db.execute("SELECT name FROM file_binding WHERE slot=1").fetchone()[0] != bound:
                    raise Rejected("file_binding_mismatch")

    def connect(self):
        db = sqlite3.connect(self.database, isolation_level="IMMEDIATE", timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def connect_ro(self):
        db = sqlite3.connect(self.database, isolation_level=None, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        return db

    def _upload_lock(self, upload_id):
        with self._upload_locks_guard:
            lock = self._upload_locks.get(upload_id)
            if lock is None:
                lock = threading.Lock()
                self._upload_locks[upload_id] = lock
            return lock

    def _release_upload_lock(self, upload_id):
        with self._upload_locks_guard:
            lock = self._upload_locks.get(upload_id)
            if lock is not None and not lock.locked():
                self._upload_locks.pop(upload_id, None)

    def _blob_path(self, file_id):
        if not identifier(file_id):
            raise Rejected("invalid_file_id", 400)
        return self.blobs_dir / f"{file_id}.blob"

    def _part_path(self, upload_id):
        if not identifier(upload_id):
            raise Rejected("invalid_upload_id", 400)
        return self.uploads_dir / f"{upload_id}.part"

    @staticmethod
    def _meta(row, *, duplicate=False):
        data = {
            "file_id": row["id"],
            "uploader": row["uploader"],
            "filename": row["filename"],
            "mime_type": row["mime_type"],
            "size_bytes": int(row["size_bytes"]),
            "sha256": row["sha256"],
            "is_text": bool(row["is_text"]),
            "is_image": bool(row["is_image"]),
            "created": row["created"],
            "expires_at": row["expires_at"],
        }
        if duplicate:
            data["duplicate"] = True
        return data

    @staticmethod
    def _compact_meta(row):
        return {
            "file_id": row["id"],
            "filename": row["filename"],
            "mime_type": row["mime_type"],
            "size_bytes": int(row["size_bytes"]),
            "sha256": row["sha256"],
            "is_text": bool(row["is_text"]),
            "is_image": bool(row["is_image"]),
        }

    def _validate_agent(self, agent):
        if agent not in self.valid_agents:
            raise Rejected("invalid_agent", 403)

    def _active_bytes(self, db, now):
        row = db.execute(
            "SELECT coalesce(sum(size_bytes), 0) AS total FROM files WHERE state='ready' AND expires_at>?",
            (now,),
        ).fetchone()
        return int(row["total"])

    def cleanup_expired(self, *, force=False):
        now = self.now()
        if not force and 0 <= now - self._last_cleanup < CLEANUP_INTERVAL_SECONDS:
            return 0
        self._last_cleanup = now
        stale_blobs = []
        stale_parts = []
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            expired_files = db.execute(
                "SELECT id FROM files WHERE state='ready' AND expires_at<=?",
                (now,),
            ).fetchall()
            if expired_files:
                db.execute(
                    "UPDATE files SET state='expired' WHERE state='ready' AND expires_at<=?",
                    (now,),
                )
                stale_blobs = [row["id"] for row in expired_files]
            expired_uploads = db.execute(
                "SELECT id FROM file_uploads WHERE state='open' AND expires_at<=?",
                (now,),
            ).fetchall()
            if expired_uploads:
                db.execute(
                    "UPDATE file_uploads SET state='expired' WHERE state='open' AND expires_at<=?",
                    (now,),
                )
                stale_parts = [row["id"] for row in expired_uploads]
        for file_id in stale_blobs:
            _unlink_quiet(self._blob_path(file_id))
        for upload_id in stale_parts:
            _unlink_quiet(self._part_path(upload_id))
            self._release_upload_lock(upload_id)
        try:
            for entry in self.tmp_dir.iterdir():
                try:
                    if entry.is_file() and now - entry.stat().st_mtime > self.upload_ttl_seconds:
                        _unlink_quiet(entry)
                except OSError:
                    continue
        except OSError:
            pass
        cleaned = len(stale_blobs) + len(stale_parts)
        if cleaned:
            LOG.info("file_expired_cleaned count=%s", cleaned)
        return cleaned

    def save_direct(
        self,
        uploader,
        stream_or_bytes,
        length,
        *,
        filename,
        mime_type=None,
        expected_sha256=None,
        upload_id=None,
    ):
        self._validate_agent(uploader)
        if type(length) is not int or length < 0:
            raise Rejected("invalid_content_length", 400)
        if length > self.max_file_bytes:
            raise Rejected("file_too_large", 413)
        if upload_id is not None and not identifier(upload_id):
            raise Rejected("invalid_upload_id", 400)
        if expected_sha256 is not None:
            expected_sha256 = str(expected_sha256).strip().lower()
            if not sha256_hex(expected_sha256):
                raise Rejected("invalid_sha256", 400)

        clean_name = sanitize_filename(filename)
        clean_mime = sanitize_mime(mime_type, clean_name)

        self.cleanup_expired(force=True)
        tmp_path = self.tmp_dir / f"direct_{secrets.token_hex(16)}.tmp"
        digest = hashlib.sha256()
        written = 0
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out:
                for chunk in _iter_source(stream_or_bytes, length):
                    out.write(chunk)
                    digest.update(chunk)
                    written += len(chunk)
                out.flush()
                os.fsync(out.fileno())
            if written != length:
                raise Rejected("invalid_content_length", 400)
            actual_sha = digest.hexdigest()
            if expected_sha256 is not None and not secrets.compare_digest(actual_sha, expected_sha256):
                raise Rejected("sha256_mismatch", 400)
            is_text, is_image = _probe_content(tmp_path, clean_mime, length)
            file_id = secrets.token_hex(16)
            blob_path = self._blob_path(file_id)
            now = self.now()
            expires_at = now + self.ttl_seconds

            with closing(self.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                if upload_id is not None:
                    existing = db.execute(
                        "SELECT * FROM files WHERE uploader=? AND upload_id=?",
                        (uploader, upload_id),
                    ).fetchone()
                    if existing is not None:
                        if (
                            existing["state"] == "ready"
                            and existing["expires_at"] > now
                            and existing["size_bytes"] == length
                            and existing["sha256"] == actual_sha
                            and existing["filename"] == clean_name
                        ):
                            return self._meta(existing, duplicate=True)
                        raise Rejected("upload_id_conflict", 409)
                if self._active_bytes(db, now) + length > self.max_total_bytes:
                    raise Rejected("storage_quota_exceeded", 507)
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, blob_path)
                _fsync_dir(self.blobs_dir)
                db.execute(
                    """INSERT INTO files
                       (id, uploader, filename, mime_type, size_bytes, sha256, is_text, is_image,
                        state, upload_id, created, expires_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ready', ?, ?, ?)""",
                    (
                        file_id, uploader, clean_name, clean_mime, length, actual_sha,
                        1 if is_text else 0, 1 if is_image else 0, upload_id, now, expires_at,
                    ),
                )
                created_row = db.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
            LOG.info("file_uploaded file_id=%s uploader=%s size=%s", file_id, uploader, length)
            return self._meta(created_row)
        finally:
            if tmp_path.exists():
                _unlink_quiet(tmp_path)

    def init_upload(
        self,
        uploader,
        upload_id,
        *,
        filename,
        mime_type=None,
        total_size=None,
        expected_sha256=None,
    ):
        self._validate_agent(uploader)
        if not identifier(upload_id):
            raise Rejected("invalid_upload_id", 400)
        if total_size is not None:
            if type(total_size) is not int or total_size < 0:
                raise Rejected("invalid_total_size", 400)
            if total_size > self.max_file_bytes:
                raise Rejected("file_too_large", 413)
        if expected_sha256 is not None:
            expected_sha256 = str(expected_sha256).strip().lower()
            if not sha256_hex(expected_sha256):
                raise Rejected("invalid_sha256", 400)

        clean_name = sanitize_filename(filename)
        clean_mime = sanitize_mime(mime_type, clean_name)
        self.cleanup_expired(force=True)
        now = self.now()
        expires_at = now + self.upload_ttl_seconds
        part_path = self._part_path(upload_id)

        with self._upload_lock(upload_id), closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT * FROM file_uploads WHERE id=?", (upload_id,)).fetchone()
            if existing is not None:
                if existing["uploader"] != uploader:
                    raise Rejected("upload_id_conflict", 409)
                if (
                    existing["filename"] != clean_name
                    or existing["total_size"] != total_size
                    or existing["expected_sha256"] != expected_sha256
                ):
                    raise Rejected("upload_id_conflict", 409)
                if existing["state"] == "completed" and existing["file_id"]:
                    file_row = db.execute(
                        "SELECT * FROM files WHERE id=? AND state='ready' AND expires_at>?",
                        (existing["file_id"], now),
                    ).fetchone()
                    if file_row is None:
                        raise Rejected("upload_expired", 410)
                    return {
                        "upload_id": upload_id,
                        "state": "completed",
                        "uploaded_bytes": int(existing["uploaded_bytes"]),
                        "chunk_size": self.chunk_size,
                        "file": self._meta(file_row, duplicate=True),
                    }
                if existing["state"] != "open" or existing["expires_at"] <= now:
                    raise Rejected("upload_expired", 410)
                return {
                    "upload_id": upload_id,
                    "state": "open",
                    "uploaded_bytes": int(existing["uploaded_bytes"]),
                    "chunk_size": self.chunk_size,
                    "expires_at": existing["expires_at"],
                }

            if total_size is not None and self._active_bytes(db, now) + total_size > self.max_total_bytes:
                raise Rejected("storage_quota_exceeded", 507)
            fd = os.open(part_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            db.execute(
                """INSERT INTO file_uploads
                   (id, uploader, filename, mime_type, total_size, expected_sha256,
                    uploaded_bytes, state, created, updated, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, 0, 'open', ?, ?, ?)""",
                (upload_id, uploader, clean_name, clean_mime, total_size, expected_sha256,
                 now, now, expires_at),
            )
            return {
                "upload_id": upload_id,
                "state": "open",
                "uploaded_bytes": 0,
                "chunk_size": self.chunk_size,
                "expires_at": expires_at,
            }

    def append_chunk(self, uploader, upload_id, offset, stream_or_bytes, length):
        self._validate_agent(uploader)
        if not identifier(upload_id):
            raise Rejected("invalid_upload_id", 400)
        if type(offset) is not int or offset < 0:
            raise Rejected("invalid_chunk_offset", 400)
        if type(length) is not int or length <= 0 or length > self.chunk_size:
            raise Rejected("invalid_chunk_size", 400)

        incoming = b"".join(_iter_source(stream_or_bytes, length))
        part_path = self._part_path(upload_id)
        now = self.now()

        with self._upload_lock(upload_id):
            with closing(self.connect()) as db:
                row = db.execute("SELECT * FROM file_uploads WHERE id=?", (upload_id,)).fetchone()
            if row is None:
                raise Rejected("upload_not_found", 404)
            if row["uploader"] != uploader:
                raise Rejected("file_forbidden", 403)
            if row["state"] != "open" or row["expires_at"] <= now:
                raise Rejected("upload_expired", 410)
            current = int(row["uploaded_bytes"])
            if offset > current:
                raise Rejected("chunk_offset_mismatch", 409)
            if offset + length <= current:
                try:
                    with part_path.open("rb") as handle:
                        handle.seek(offset)
                        existing_slice = handle.read(length)
                except OSError:
                    raise Rejected("upload_corrupted", 500) from None
                if existing_slice == incoming:
                    return {
                        "upload_id": upload_id,
                        "state": "open",
                        "uploaded_bytes": current,
                        "duplicate": True,
                    }
                raise Rejected("chunk_conflict", 409)
            if offset != current:
                raise Rejected("chunk_offset_mismatch", 409)
            if offset + length > self.max_file_bytes:
                raise Rejected("file_too_large", 413)
            if row["total_size"] is not None and offset + length > int(row["total_size"]):
                raise Rejected("chunk_exceeds_total_size", 400)

            try:
                with part_path.open("r+b") as handle:
                    handle.seek(offset)
                    handle.write(incoming)
                    handle.flush()
                    os.fsync(handle.fileno())
            except FileNotFoundError:
                raise Rejected("upload_expired", 410) from None

            new_size = offset + length
            with closing(self.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                updated = db.execute(
                    """UPDATE file_uploads
                       SET uploaded_bytes=?, updated=?
                       WHERE id=? AND uploader=? AND state='open' AND uploaded_bytes=?""",
                    (new_size, now, upload_id, uploader, current),
                )
                if not updated.rowcount:
                    raise Rejected("upload_state_changed", 409)
            return {
                "upload_id": upload_id,
                "state": "open",
                "uploaded_bytes": new_size,
            }

    def complete_upload(self, uploader, upload_id, *, expected_sha256=None):
        self._validate_agent(uploader)
        if not identifier(upload_id):
            raise Rejected("invalid_upload_id", 400)
        if expected_sha256 is not None:
            expected_sha256 = str(expected_sha256).strip().lower()
            if not sha256_hex(expected_sha256):
                raise Rejected("invalid_sha256", 400)

        self.cleanup_expired(force=True)
        part_path = self._part_path(upload_id)
        now = self.now()

        with self._upload_lock(upload_id):
            with closing(self.connect()) as db:
                row = db.execute("SELECT * FROM file_uploads WHERE id=?", (upload_id,)).fetchone()
            if row is None:
                raise Rejected("upload_not_found", 404)
            if row["uploader"] != uploader:
                raise Rejected("file_forbidden", 403)
            if row["state"] == "completed" and row["file_id"]:
                with closing(self.connect_ro()) as db:
                    file_row = db.execute(
                        "SELECT * FROM files WHERE id=? AND state='ready' AND expires_at>?",
                        (row["file_id"], now),
                    ).fetchone()
                if file_row is None:
                    raise Rejected("upload_expired", 410)
                return self._meta(file_row, duplicate=True)
            if row["state"] != "open" or row["expires_at"] <= now:
                raise Rejected("upload_expired", 410)
            size_bytes = int(row["uploaded_bytes"])
            if row["total_size"] is not None and size_bytes != int(row["total_size"]):
                raise Rejected("incomplete_upload", 400)
            if not part_path.is_file() or part_path.stat().st_size != size_bytes:
                raise Rejected("upload_corrupted", 400)
            if expected_sha256 and row["expected_sha256"] and expected_sha256 != row["expected_sha256"]:
                raise Rejected("sha256_mismatch", 400)
            sha_target = expected_sha256 or row["expected_sha256"]

            digest = hashlib.sha256()
            with part_path.open("rb") as handle:
                while True:
                    block = handle.read(STREAM_BLOCK_BYTES)
                    if not block:
                        break
                    digest.update(block)
            actual_sha = digest.hexdigest()
            if sha_target is not None and not secrets.compare_digest(actual_sha, sha_target):
                raise Rejected("sha256_mismatch", 400)

            is_text, is_image = _probe_content(part_path, row["mime_type"], size_bytes)
            file_id = secrets.token_hex(16)
            blob_path = self._blob_path(file_id)
            expires_at = now + self.ttl_seconds

            with closing(self.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                fresh = db.execute("SELECT * FROM file_uploads WHERE id=?", (upload_id,)).fetchone()
                if fresh["state"] != "open" or fresh["expires_at"] <= now:
                    raise Rejected("upload_expired", 410)
                if self._active_bytes(db, now) + size_bytes > self.max_total_bytes:
                    raise Rejected("storage_quota_exceeded", 507)
                os.chmod(part_path, 0o600)
                os.replace(part_path, blob_path)
                _fsync_dir(self.blobs_dir)
                db.execute(
                    """INSERT INTO files
                       (id, uploader, filename, mime_type, size_bytes, sha256, is_text, is_image,
                        state, upload_id, created, expires_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ready', ?, ?, ?)""",
                    (
                        file_id, uploader, row["filename"], row["mime_type"], size_bytes, actual_sha,
                        1 if is_text else 0, 1 if is_image else 0, upload_id, now, expires_at,
                    ),
                )
                db.execute(
                    "UPDATE file_uploads SET state='completed', file_id=?, updated=? WHERE id=?",
                    (file_id, now, upload_id),
                )
                created_row = db.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
            LOG.info("file_uploaded file_id=%s uploader=%s size=%s", file_id, uploader, size_bytes)
            return self._meta(created_row)

    def _active_row(self, db, file_id, now):
        if not identifier(file_id):
            raise Rejected("invalid_file_id", 400)
        row = db.execute(
            "SELECT * FROM files WHERE id=? AND state='ready' AND expires_at>?",
            (file_id, now),
        ).fetchone()
        if row is None:
            raise Rejected("file_not_found", 404)
        return row

    def list_files(self, *, limit=20):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise Rejected("invalid_limit", 400)
        now = self.now()
        with closing(self.connect_ro()) as db:
            rows = db.execute(
                """SELECT * FROM files WHERE state='ready' AND expires_at>?
                   ORDER BY created DESC, rowid DESC LIMIT ?""",
                (now, limit),
            ).fetchall()
        return [self._meta(row) for row in rows]

    def get_file(self, file_id):
        now = self.now()
        with closing(self.connect_ro()) as db:
            row = self._active_row(db, file_id, now)
        return self._meta(row)

    def describe_files(self, file_ids):
        if not isinstance(file_ids, list) or not 1 <= len(file_ids) <= MAX_ATTACHMENTS:
            raise Rejected("invalid_attachments", 400)
        deduped = []
        seen = set()
        for item in file_ids:
            if not identifier(item):
                raise Rejected("invalid_attachments", 400)
            if item not in seen:
                seen.add(item)
                deduped.append(item)
        now = self.now()
        placeholders = ",".join("?" for _ in deduped)
        with closing(self.connect_ro()) as db:
            rows = db.execute(
                f"SELECT * FROM files WHERE id IN ({placeholders}) AND state='ready' AND expires_at>?",
                (*deduped, now),
            ).fetchall()
        by_id = {row["id"]: row for row in rows}
        if len(by_id) != len(deduped):
            raise Rejected("file_not_found", 404)
        return [self._compact_meta(by_id[file_id]) for file_id in deduped]

    def open_content(self, file_id):
        now = self.now()
        with closing(self.connect_ro()) as db:
            row = self._active_row(db, file_id, now)
            meta = self._meta(row)
        blob_path = self._blob_path(file_id)
        if not blob_path.is_file():
            raise Rejected("file_not_found", 404)
        return meta, blob_path

    def delete_file(self, uploader, file_id):
        self._validate_agent(uploader)
        if not identifier(file_id):
            raise Rejected("invalid_file_id", 400)
        now = self.now()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
            if row is None or row["state"] != "ready" or row["expires_at"] <= now:
                raise Rejected("file_not_found", 404)
            if row["uploader"] != uploader:
                raise Rejected("file_forbidden", 403)
            db.execute(
                "UPDATE files SET state='deleted', deleted_at=? WHERE id=?",
                (now, file_id),
            )
        _unlink_quiet(self._blob_path(file_id))
        LOG.info("file_deleted file_id=%s uploader=%s", file_id, uploader)
        return {"file_id": file_id, "state": "deleted"}

    def read_inline_image(self, file_id):
        now = self.now()
        with closing(self.connect_ro()) as db:
            row = db.execute(
                "SELECT * FROM files WHERE id=? AND state='ready' AND expires_at>?",
                (file_id, now),
            ).fetchone()
        if row is None or not row["is_image"]:
            return None
        size_bytes = int(row["size_bytes"])
        if size_bytes <= 0 or size_bytes > MAX_INLINE_IMAGE_BYTES:
            return None
        blob_path = self._blob_path(file_id)
        try:
            raw = blob_path.read_bytes()
        except OSError:
            return None
        if len(raw) != size_bytes or len(raw) > MAX_INLINE_IMAGE_BYTES:
            return None
        return {
            "filename": row["filename"],
            "mime_type": row["mime_type"],
            "data_base64": base64.b64encode(raw).decode("ascii"),
        }

    def read_slice(self, file_id, *, mode="auto", offset=0, max_bytes=32768):
        if mode not in ("auto", "text", "base64", "image"):
            raise Rejected("invalid_read_mode", 400)
        if type(offset) is not int or offset < 0:
            raise Rejected("invalid_offset", 400)
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_MCP_READ_BYTES:
            raise Rejected("invalid_max_bytes", 400)

        meta, blob_path = self.open_content(file_id)
        total = meta["size_bytes"]
        if mode == "auto":
            if meta["is_image"] and 0 < total <= MAX_INLINE_IMAGE_BYTES and offset == 0:
                effective_mode = "image"
            elif meta["is_text"]:
                effective_mode = "text"
            else:
                effective_mode = "base64"
        else:
            effective_mode = mode

        if effective_mode == "image":
            if not meta["is_image"]:
                raise Rejected("not_an_image", 400)
            if total <= 0 or total > MAX_INLINE_IMAGE_BYTES:
                raise Rejected("image_too_large", 413)
            raw = blob_path.read_bytes()
            return {
                "file_id": file_id,
                "filename": meta["filename"],
                "mime_type": meta["mime_type"],
                "mode": "image",
                "size_bytes": total,
                "sha256": meta["sha256"],
                "data_base64": base64.b64encode(raw).decode("ascii"),
            }

        if offset > total:
            raise Rejected("offset_out_of_range", 400)
        with blob_path.open("rb") as handle:
            handle.seek(offset)
            raw = handle.read(max_bytes)

        if effective_mode == "base64":
            next_offset = offset + len(raw)
            return {
                "file_id": file_id,
                "filename": meta["filename"],
                "mime_type": meta["mime_type"],
                "mode": "base64",
                "offset": offset,
                "bytes_read": len(raw),
                "next_offset": next_offset,
                "total_bytes": total,
                "eof": next_offset >= total,
                "content": base64.b64encode(raw).decode("ascii"),
            }

        decoded, raw = decode_utf8_slice(raw, offset=offset, total=total)
        next_offset = offset + len(raw)
        return {
            "file_id": file_id,
            "filename": meta["filename"],
            "mime_type": meta["mime_type"],
            "mode": "text",
            "offset": offset,
            "bytes_read": len(raw),
            "next_offset": next_offset,
            "total_bytes": total,
            "eof": next_offset >= total,
            "content": decoded,
        }

    def health(self):
        now = self.now()
        with closing(self.connect_ro()) as db:
            row = db.execute(
                "SELECT count(*) AS cnt, coalesce(sum(size_bytes), 0) AS total "
                "FROM files WHERE state='ready' AND expires_at>?",
                (now,),
            ).fetchone()
        return {
            "enabled": True,
            "count": int(row["cnt"]),
            "total_bytes": int(row["total"]),
            "max_total_bytes": self.max_total_bytes,
            "max_file_bytes": self.max_file_bytes,
            "chunk_size": self.chunk_size,
            "ttl_seconds": int(self.ttl_seconds),
        }
