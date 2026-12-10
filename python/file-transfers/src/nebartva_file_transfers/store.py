"""Persistent staging engine; authorization is delegated to the resource service.

The authority hook must call Nebartva for *each* HTTP request and return its
verified principal/session and grant deadline. It must not cache an allow.
MCP preparation and consumption require a fresh Access from the service's MCP
authority adapter; Access is an internal trusted value, never a tool argument.
Framework adapters must bound blocking socket reads by the admitted deadline.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import io
import json
import math
import os
import sqlite3
import stat
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from .contract import (
    CHUNK_SIZE_BYTES,
    EMPTY_SHA256,
    MAX_SAFE_INTEGER,
    Descriptor,
    ValidationError,
    decode_sha256,
    encode_sha256,
    parse_route,
    validate_lifecycle_input,
    validate_origin,
    validate_prepare_upload,
)

_TERMINAL = {"consumed", "released", "expired", "failed"}


def _failed(code: str = "unavailable") -> str:
    """The stored error of a failed transfer: the fixed message for its code."""
    return json.dumps(
        {
            "code": code,
            "message": code.replace("_", " ").capitalize(),
            "retryable": code in {"quota_exceeded", "unavailable"},
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _grant(access: Access) -> float:
    """The grant's deadline; a standing grant has none."""
    return math.inf if access.grant_deadline is None else access.grant_deadline


class TransferError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class Access:
    """Trusted authority answer, freshly obtained for the current operation."""

    agent_id: str
    session_fingerprint: str
    #: Unix seconds the grant expires at; ``None`` is an approved standing grant.
    grant_deadline: float | None


@dataclass(frozen=True, slots=True)
class Request:
    """Observed request binding and opaque attestation passed to authority hook."""

    method: str
    path_query: str
    body_sha256: str
    attestation: str
    content_type: str = "application/octet-stream"
    idempotency_key: str | None = None


@dataclass(frozen=True, slots=True)
class Binding:
    """Immutable service-owned context; contains no credential or cached allow."""

    transfer_id: str
    direction: str
    operation: str
    context: Mapping[str, Any]
    requirement: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class Limits:
    max_file_bytes: int = 2 * 1024**3
    global_bytes: int = 32 * 1024**3
    session_bytes: int = 8 * 1024**3
    global_handles: int = 256
    session_handles: int = 64


Authority = Callable[[Request, Binding | None], Access]


class UploadSource(io.BufferedIOBase):
    """Callback-scoped immutable reader; re-admit after waits and before effects."""

    def __init__(self, source: BinaryIO, admit: Callable[[], None]):
        super().__init__()
        self._source = source
        self._admission = admit
        self._io_lock = threading.RLock()

    def admit(self) -> None:
        if self.closed:
            raise TransferError("transfer_in_use")
        self._admission()

    def read(self, size: int = -1) -> bytes:
        with self._io_lock:
            self.admit()
            data = self._source.read(size)
            self.admit()
            return data

    def read1(self, size: int = -1) -> bytes:
        return self.read(size)

    def readinto(self, buffer) -> int:
        with self._io_lock:
            self.admit()
            result = self._source.readinto(buffer)
            self.admit()
            return result

    def readinto1(self, buffer) -> int:
        return self.readinto(buffer)

    def seek(self, offset: int, whence: int = 0) -> int:
        with self._io_lock:
            self.admit()
            return self._source.seek(offset, whence)

    def tell(self) -> int:
        with self._io_lock:
            self.admit()
            return self._source.tell()

    def readable(self) -> bool:
        return not self.closed

    def seekable(self) -> bool:
        return not self.closed

    def fileno(self) -> int:
        raise io.UnsupportedOperation("Upload leases do not expose file descriptors")

    def close(self) -> None:
        with self._io_lock:
            if not self.closed:
                self._source.close()
                super().close()


class Store:
    def __init__(
        self,
        directory: str | Path,
        *,
        service_id: str,
        origin: str,
        authorize: Authority,
        limits: Limits | None = None,
        access: str = "read_write",
        clock: Callable[[], float] = time.time,
    ):
        if access not in {"read", "read_write"}:
            raise ValidationError("Invalid transport access")
        self.directory = Path(os.path.abspath(directory))
        if self.directory.resolve() != self.directory:
            raise ValidationError("Staging directory must not traverse symlinks")
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory_info = self.directory.stat()
        if (
            not stat.S_ISDIR(directory_info.st_mode)
            or directory_info.st_uid != os.getuid()
            or stat.S_IMODE(directory_info.st_mode) != 0o700
        ):
            raise ValidationError("Staging directory must be owned and mode 0700")
        self.service_id = service_id
        self.origin = validate_origin(origin)
        self.authorize = authorize
        limits = limits if limits is not None else Limits()
        self.limits = limits
        if (
            any(
                type(value) is not int or not 0 < value <= MAX_SAFE_INTEGER
                for value in (getattr(limits, name) for name in limits.__dataclass_fields__)
            )
            or limits.session_bytes > limits.global_bytes
            or limits.session_handles > limits.global_handles
            or limits.max_file_bytes > limits.session_bytes
        ):
            raise ValidationError("Invalid transfer limits")
        self.access = access
        self.clock = clock
        self._receivers: set[str] = set()
        self._consumers: set[str] = set()
        self._downloads = 0
        self._lock = threading.RLock()
        self._closed = False
        self._closing = False
        self._producers: dict[str, tuple[str, str]] = {}
        db_path = self.directory / "transfers.sqlite3"
        for name in (
            "transfers.sqlite3",
            "store.lock",
            "transfers.sqlite3-journal",
            "transfers.sqlite3-wal",
            "transfers.sqlite3-shm",
        ):
            candidate = self.directory / name
            if candidate.is_symlink():
                raise ValidationError("Staging files must not be symlinks")
            if candidate.exists():
                info = candidate.stat()
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                ):
                    raise ValidationError("Staging files must be owned and mode 0600")
        if not db_path.exists():
            os.close(os.open(db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        self._lock_file = os.open(
            self.directory / "store.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
        )
        try:
            fcntl.flock(self._lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(self._lock_file)
            raise TransferError("unavailable") from exc
        self._db = sqlite3.connect(
            db_path, check_same_thread=False, isolation_level=None
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=DELETE")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS transfers (
                id TEXT PRIMARY KEY, direction TEXT NOT NULL, status TEXT NOT NULL,
                owner TEXT NOT NULL, session TEXT NOT NULL, operation TEXT NOT NULL,
                context TEXT NOT NULL, requirement TEXT NOT NULL, filename TEXT NOT NULL,
                mime_type TEXT NOT NULL, size INTEGER, sha256 TEXT, created REAL NOT NULL,
                expires REAL NOT NULL, reservation INTEGER NOT NULL, error TEXT
            );
            CREATE TABLE IF NOT EXISTS chunks (
                transfer_id TEXT NOT NULL REFERENCES transfers(id) ON DELETE CASCADE,
                chunk_index INTEGER NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
                PRIMARY KEY (transfer_id, chunk_index)
            );
        """)
        # An interrupted receiver never creates ready state. Verified chunks remain.
        with self._lock:
            self._db.execute(
                "UPDATE transfers SET status='reserved' WHERE status='receiving'"
            )
            self._db.execute(
                "UPDATE transfers SET status='failed',reservation=0,error=? WHERE status='preparing'",
                (
                    _failed(),
                ),
            )
            for partial in self.directory.glob("*.partial"):
                partial.unlink(missing_ok=True)
            self._recover_files()
            self.cleanup()

    def _recover_files(self) -> None:
        """Reconcile only library-namespaced bytes after exclusive ownership."""
        rows = {row["id"]: row for row in self._db.execute("SELECT * FROM transfers")}
        for transfer_id, row in rows.items():
            path = self._path(transfer_id)
            if row["status"] == "ready":
                try:
                    info = path.lstat()
                    valid = (
                        stat.S_ISREG(info.st_mode)
                        and info.st_uid == os.getuid()
                        and stat.S_IMODE(info.st_mode) == 0o600
                        and info.st_size == row["size"]
                    )
                except FileNotFoundError:
                    valid = False
                if not valid:
                    self._db.execute(
                        "UPDATE transfers SET status='failed',reservation=0,error=? WHERE id=?",
                        (
                            _failed(),
                            transfer_id,
                        ),
                    )
                    self._delete_bytes(transfer_id)
            if row["status"] == "reserved":
                for receipt in self._db.execute(
                    "SELECT * FROM chunks WHERE transfer_id=?", (transfer_id,)
                ).fetchall():
                    chunk = self._path(transfer_id, receipt["chunk_index"])
                    try:
                        info = chunk.lstat()
                        valid = (
                            stat.S_ISREG(info.st_mode)
                            and info.st_uid == os.getuid()
                            and stat.S_IMODE(info.st_mode) == 0o600
                            and info.st_size == receipt["size"]
                        )
                    except FileNotFoundError:
                        valid = False
                    if not valid:
                        chunk.unlink(missing_ok=True)
                        self._db.execute(
                            "DELETE FROM chunks WHERE transfer_id=? AND chunk_index=?",
                            (transfer_id, receipt["chunk_index"]),
                        )
        for path in self.directory.iterdir():
            if path.name.endswith(".data"):
                transfer_id = path.name[:-5]
                suffix = None
            elif ".chunk." in path.name:
                transfer_id, suffix = path.name.split(".chunk.", 1)
                if not suffix.isdecimal() or str(int(suffix)) != suffix:
                    continue
            else:
                continue
            try:
                if str(uuid.UUID(transfer_id)) != transfer_id:
                    continue
            except ValueError:
                continue
            row = self._record(transfer_id)
            if suffix is None:
                keep = row is not None and row["status"] in {"ready", "claimed"}
            else:
                keep = (
                    row is not None
                    and row["status"] == "reserved"
                    and self._db.execute(
                        "SELECT 1 FROM chunks WHERE transfer_id=? AND chunk_index=?",
                        (transfer_id, int(suffix)),
                    ).fetchone()
                    is not None
                )
            if not keep:
                path.unlink(missing_ok=True)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closing = True
            if self._consumers or self._receivers or self._producers or self._downloads:
                # Synchronous waiting can deadlock a callback using an async
                # provider on the caller's event loop. Retain DB and ownership;
                # the host must drain callbacks and retry close.
                raise TransferError("transfer_in_use")
            self._closed = True
            self._db.close()
            os.close(self._lock_file)

    def _path(self, transfer_id: str, chunk: int | None = None) -> Path:
        return self.directory / (
            f"{transfer_id}.data" if chunk is None else f"{transfer_id}.chunk.{chunk}"
        )

    def _record(self, transfer_id: str) -> sqlite3.Row | None:
        return self._db.execute(
            "SELECT * FROM transfers WHERE id=?", (transfer_id,)
        ).fetchone()

    def _binding(self, row: sqlite3.Row) -> Binding:
        return Binding(
            row["id"],
            row["direction"],
            row["operation"],
            json.loads(row["context"]),
            json.loads(row["requirement"]),
        )

    def _check_access(self, access: Access) -> None:
        if (
            self._closing
            or not isinstance(access, Access)
            or not isinstance(access.agent_id, str)
            or not access.agent_id
            or not isinstance(access.session_fingerprint, str)
            or not access.session_fingerprint
            or (
                access.grant_deadline is not None
                and (
                    type(access.grant_deadline) not in {int, float}
                    or not math.isfinite(access.grant_deadline)
                    or access.grant_deadline <= self.clock()
                )
            )
        ):
            raise TransferError("permission_denied")

    def _owner(self, access: Access, row: sqlite3.Row | None) -> sqlite3.Row:
        self._check_access(access)
        if row is None or (row["owner"], row["session"]) != (
            access.agent_id,
            access.session_fingerprint,
        ):
            raise TransferError("not_found")
        if row["expires"] <= self.clock() or row["status"] == "expired":
            raise TransferError("transfer_expired")
        return row

    def _admit(self, request: Request) -> tuple[sqlite3.Row, Access, Any]:
        route = parse_route(request.method, request.path_query)
        decode_sha256(request.body_sha256)
        if request.method in {"GET", "POST"} and request.body_sha256 != EMPTY_SHA256:
            raise TransferError("invalid_argument")
        # Internal metadata lookup does not reveal existence. Always invoke authority,
        # even for unknown IDs, and surface authority denials before owner/lifecycle.
        row = self._record(route.transfer_id)
        access = self.authorize(request, self._binding(row) if row else None)
        self._check_access(access)
        if self.access == "read" and request.method != "GET":
            raise TransferError("permission_denied")
        self.cleanup()
        row = self._owner(access, self._record(route.transfer_id))
        return row, access, route

    def _descriptor(self, row: sqlite3.Row) -> Descriptor:
        value = {
            "transfer_id": row["id"],
            "service_id": self.service_id,
            "direction": row["direction"],
            "status": row["status"],
            "filename": row["filename"],
            "mime_type": row["mime_type"],
            "size_bytes": row["size"],
            "sha256": row["sha256"],
            "expires_at": int(row["expires"]),
            "url": self.origin + f"/mcp/transfers/{row['id']}/content",
            "chunk_size_bytes": CHUNK_SIZE_BYTES,
        }
        if row["error"] is not None:
            value["error"] = json.loads(row["error"])
        return Descriptor.from_dict(value, expected_origin=self.origin)

    @staticmethod
    def _json(value: Mapping[str, Any]) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)

    def _reserve(
        self,
        access: Access,
        *,
        operation: str,
        context: Mapping[str, Any],
        requirement: Mapping[str, Any],
        filename: str,
        mime_type: str,
        size_bytes: int | None,
        sha256: str | None,
        direction: str,
        domain_max_bytes: int | None,
    ) -> Descriptor:
        self._check_access(access)
        maximum = min(
            self.limits.max_file_bytes,
            domain_max_bytes
            if domain_max_bytes is not None
            else self.limits.max_file_bytes,
        )
        if type(maximum) is not int or maximum <= 0:
            raise ValidationError("Invalid operation file limit")
        reservation = size_bytes if size_bytes is not None else maximum
        if reservation > maximum:
            raise TransferError("too_large")
        now = self.clock()
        transfer_id = str(uuid.uuid4())
        with self._lock:
            self.cleanup()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                all_rows = self._db.execute(
                    "SELECT owner,session,reservation FROM transfers WHERE status NOT IN ('consumed','released','expired','failed')"
                ).fetchall()
                owned = [
                    r
                    for r in all_rows
                    if (r["owner"], r["session"])
                    == (access.agent_id, access.session_fingerprint)
                ]
                if (
                    len(all_rows) >= self.limits.global_handles
                    or len(owned) >= self.limits.session_handles
                    or sum(r["reservation"] for r in all_rows) + reservation
                    > self.limits.global_bytes
                    or sum(r["reservation"] for r in owned) + reservation
                    > self.limits.session_bytes
                ):
                    raise TransferError("quota_exceeded")
                self._db.execute(
                    "INSERT INTO transfers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        transfer_id,
                        direction,
                        "reserved" if direction == "upload" else "preparing",
                        access.agent_id,
                        access.session_fingerprint,
                        operation,
                        self._json(context),
                        self._json(requirement),
                        filename,
                        mime_type,
                        size_bytes,
                        sha256,
                        now,
                        now + 1800,
                        reservation,
                        None,
                    ),
                )
                descriptor = self._descriptor(self._record(transfer_id))
                self._db.execute("COMMIT")
                return descriptor
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def prepare_upload(
        self,
        access: Access,
        *,
        operation: str,
        context: Mapping[str, Any],
        requirement: Mapping[str, Any],
        filename: str,
        mime_type: str,
        size_bytes: int,
        sha256: str,
        domain_max_bytes: int | None = None,
    ) -> Descriptor:
        if self.access != "read_write":
            raise TransferError("permission_denied")
        validate_prepare_upload(
            {
                "operation": operation,
                "context": dict(context),
                "filename": filename,
                "mime_type": mime_type,
                "size_bytes": size_bytes,
                "sha256": sha256,
            }
        )
        return self._reserve(
            access,
            operation=operation,
            context=context,
            requirement=requirement,
            filename=filename,
            mime_type=mime_type,
            size_bytes=size_bytes,
            sha256=sha256,
            direction="upload",
            domain_max_bytes=domain_max_bytes,
        )

    def binding_for_authorization(self, transfer_id: str) -> Binding | None:
        """Internal adapter lookup; never expose this result before authority approval."""
        validate_lifecycle_input({"transfer_id": transfer_id})
        with self._lock:
            row = self._record(transfer_id)
            return self._binding(row) if row is not None else None

    def reserved_upload_digest(self, transfer_id: str) -> str | None:
        """Internal adapter lookup of the SHA-256 reserved by prepare_upload.

        This is service state, never a value read from a request. It binds a
        whole-file PUT before authorization; never expose it to a caller.
        """
        validate_lifecycle_input({"transfer_id": transfer_id})
        with self._lock:
            row = self._record(transfer_id)
            if row is None or row["direction"] != "upload" or row["sha256"] is None:
                return None
            return row["sha256"]

    def status(self, access: Access, transfer_id: str) -> Descriptor:
        """MCP status; access must be newly authorized for this bound operation."""
        with self._lock:
            self.cleanup()
            row = self._owner(access, self._record(transfer_id))
            if self.access == "read" and row["direction"] != "download":
                raise TransferError("permission_denied")
            return self._descriptor(row)

    def release(self, access: Access, transfer_id: str) -> dict[str, bool]:
        with self._lock:
            row = self._owner(access, self._record(transfer_id))
            if self.access == "read" and row["direction"] != "download":
                raise TransferError("permission_denied")
            if (
                row["status"] in {"claimed", "receiving"}
                or transfer_id in self._receivers
            ):
                raise TransferError("transfer_in_use")
            if row["status"] not in _TERMINAL:
                self._db.execute(
                    "UPDATE transfers SET status='released',reservation=0 WHERE id=?",
                    (transfer_id,),
                )
                self._delete_bytes(transfer_id)
            return {"released": True}

    def _partial(self) -> tuple[Path, BinaryIO]:
        path = self.directory / (str(uuid.uuid4()) + ".partial")
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        return path, os.fdopen(descriptor, "wb")

    def _copy(
        self,
        source: BinaryIO,
        destination: BinaryIO,
        *,
        expected_size: int | None,
        maximum: int,
        expected_sha256: str | None,
        deadline: float,
    ) -> tuple[int, str]:
        digest = hashlib.sha256()
        size = 0
        while True:
            if self._closing:
                raise TransferError("unavailable")
            if self.clock() >= deadline:
                raise TransferError("transfer_expired")
            data = source.read(min(1024 * 1024, maximum - size + 1))
            if self._closing:
                raise TransferError("unavailable")
            if self.clock() >= deadline:
                raise TransferError("transfer_expired")
            if not isinstance(data, bytes):
                raise TransferError("invalid_argument")
            if not data:
                break
            size += len(data)
            if size > maximum or (expected_size is not None and size > expected_size):
                raise TransferError("too_large")
            digest.update(data)
            destination.write(data)
        actual = encode_sha256(digest.digest())
        if (expected_size is not None and size != expected_size) or (
            expected_sha256 is not None and actual != expected_sha256
        ):
            raise TransferError("invalid_argument")
        destination.flush()
        if stat.S_ISREG(os.fstat(destination.fileno()).st_mode):
            os.fsync(destination.fileno())
        return size, actual

    def receive(
        self,
        request: Request,
        source: BinaryIO,
        *,
        on_admit: Callable[[float], None] | None = None,
    ) -> Descriptor:
        with self._lock:
            row, access, route = self._admit(request)
            if request.method != "PUT" or row["direction"] != "upload":
                raise TransferError("invalid_argument")
            if (
                row["status"] not in {"reserved", "ready"}
                or row["id"] in self._receivers
            ):
                raise TransferError("conflict")
            if on_admit is not None:
                on_admit(min(self.clock() + 300, _grant(access), row["expires"]))
            index = route.index
            chunk_rows = self._db.execute(
                "SELECT * FROM chunks WHERE transfer_id=?", (row["id"],)
            ).fetchall()
            if index is None:
                if row["size"] > CHUNK_SIZE_BYTES:
                    raise TransferError("too_large")
                if chunk_rows:
                    raise TransferError("invalid_argument")
                expected_size = row["size"]
            else:
                if (
                    row["size"] == 0
                    or index >= (row["size"] + CHUNK_SIZE_BYTES - 1) // CHUNK_SIZE_BYTES
                ):
                    raise TransferError("invalid_argument")
                expected_size = min(
                    CHUNK_SIZE_BYTES, row["size"] - index * CHUNK_SIZE_BYTES
                )
                if row["status"] == "ready":
                    receipt = next(
                        (
                            chunk
                            for chunk in chunk_rows
                            if chunk["chunk_index"] == index
                        ),
                        None,
                    )
                    if receipt is None or receipt["sha256"] != request.body_sha256:
                        raise TransferError("conflict")
            previous_status = row["status"]
            self._receivers.add(row["id"])
            if previous_status != "ready":
                self._db.execute(
                    "UPDATE transfers SET status='receiving' WHERE id=?", (row["id"],)
                )
        path = None
        try:
            path, output = self._partial()
            with output:
                size, digest = self._copy(
                    source,
                    output,
                    expected_size=expected_size,
                    maximum=CHUNK_SIZE_BYTES,
                    expected_sha256=request.body_sha256,
                    deadline=min(
                        self.clock() + 300, _grant(access), row["expires"]
                    ),
                )
            if index is None and digest != row["sha256"]:
                raise TransferError("invalid_argument")
            with self._lock:
                current = self._record(row["id"])
                if current["expires"] <= self.clock() or current["status"] != (
                    "ready" if previous_status == "ready" else "receiving"
                ):
                    raise TransferError("transfer_expired")
                if previous_status == "ready":
                    return self._descriptor(current)
                if index is None:
                    self._replace(path, self._path(row["id"]))
                    self._db.execute(
                        "UPDATE transfers SET status='ready' WHERE id=?", (row["id"],)
                    )
                else:
                    existing = self._db.execute(
                        "SELECT * FROM chunks WHERE transfer_id=? AND chunk_index=?",
                        (row["id"], index),
                    ).fetchone()
                    if existing and (existing["size"], existing["sha256"]) != (
                        size,
                        digest,
                    ):
                        raise TransferError("conflict")
                    if not existing:
                        self._replace(path, self._path(row["id"], index))
                        self._db.execute(
                            "INSERT INTO chunks VALUES (?,?,?,?)",
                            (row["id"], index, size, digest),
                        )
                    self._db.execute(
                        "UPDATE transfers SET status='reserved' WHERE id=?",
                        (row["id"],),
                    )
                return self._descriptor(self._record(row["id"]))
        finally:
            if path is not None:
                path.unlink(missing_ok=True)
            with self._lock:
                self._receivers.discard(row["id"])
                self._db.execute(
                    "UPDATE transfers SET status=? WHERE id=? AND status='receiving'",
                    (previous_status, row["id"]),
                )

    def complete(
        self,
        request: Request,
        source: BinaryIO | None = None,
        *,
        on_admit: Callable[[float], None] | None = None,
    ) -> Descriptor:
        with self._lock:
            row, access, route = self._admit(request)
            if (
                request.method != "POST"
                or route.action != "complete"
                or row["direction"] != "upload"
            ):
                raise TransferError("invalid_argument")
            deadline = min(self.clock() + 300, _grant(access), row["expires"])
        if on_admit is not None:
            on_admit(deadline)
        if source is not None and (
            self.clock() >= deadline
            or source.read(1) != b""
            or self.clock() >= deadline
        ):
            raise TransferError("invalid_argument")
        with self._lock:
            row = self._owner(access, self._record(route.transfer_id))
            if row["status"] == "ready":
                return self._descriptor(row)
            if row["status"] != "reserved":
                raise TransferError("conflict")
            chunks = self._db.execute(
                "SELECT * FROM chunks WHERE transfer_id=? ORDER BY chunk_index",
                (row["id"],),
            ).fetchall()
            count = (row["size"] + CHUNK_SIZE_BYTES - 1) // CHUNK_SIZE_BYTES
            if count == 0 or [r["chunk_index"] for r in chunks] != list(range(count)):
                raise TransferError("transfer_not_ready")
            path, output = self._partial()
            try:
                with output:
                    for chunk in chunks:
                        with self._open(
                            self._path(row["id"], chunk["chunk_index"])
                        ) as chunk_source:
                            self._copy(
                                chunk_source,
                                output,
                                expected_size=chunk["size"],
                                maximum=CHUNK_SIZE_BYTES,
                                expected_sha256=chunk["sha256"],
                                deadline=min(
                                    self.clock() + 300,
                                    _grant(access),
                                    row["expires"],
                                ),
                            )
                    output.flush()
                    os.fsync(output.fileno())
                with self._open(path) as assembled, open(os.devnull, "wb") as sink:
                    self._copy(
                        assembled,
                        sink,
                        expected_size=row["size"],
                        maximum=self.limits.max_file_bytes,
                        expected_sha256=row["sha256"],
                        deadline=min(
                            self.clock() + 300, _grant(access), row["expires"]
                        ),
                    )
                self._replace(path, self._path(row["id"]))
                self._db.execute(
                    "UPDATE transfers SET status='ready' WHERE id=?", (row["id"],)
                )
                for chunk in chunks:
                    self._path(row["id"], chunk["chunk_index"]).unlink(missing_ok=True)
                # Retain receipt hashes for exact chunk retry validation; only
                # duplicate staged chunk bytes are removed after durable ready.
                return self._descriptor(self._record(row["id"]))
            finally:
                path.unlink(missing_ok=True)

    def _replace(self, source: Path, destination: Path) -> None:
        os.replace(source, destination)
        directory = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    @staticmethod
    def _open(path: Path) -> BinaryIO:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            os.close(descriptor)
            raise TransferError("unavailable")
        return os.fdopen(descriptor, "rb")

    def prepare_download(
        self,
        access: Access,
        *,
        operation: str,
        context: Mapping[str, Any],
        requirement: Mapping[str, Any],
        filename: str,
        mime_type: str,
        source: BinaryIO,
        domain_max_bytes: int | None = None,
    ) -> Descriptor:
        """Reserve the operation maximum and return ``preparing`` at once.

        The producer is read on a background thread, independent of the MCP
        request; the transfer becomes ``ready`` with its actual size and
        digest, or ``failed`` (``too_large`` above the reservation, otherwise
        ``unavailable``).
        """
        with self._lock:
            # Preparations start at once and run concurrently, bounded only by
            # the handle and byte reservations; nothing is queued.
            owner = (access.agent_id, access.session_fingerprint)
            descriptor = self._reserve(
                access,
                operation=operation,
                context=context,
                requirement=requirement,
                filename=filename,
                mime_type=mime_type,
                size_bytes=None,
                sha256=None,
                direction="download",
                domain_max_bytes=domain_max_bytes,
            )
            self._producers[descriptor.transfer_id] = owner
        threading.Thread(
            target=self._produce,
            args=(access, descriptor.transfer_id, source),
            name="nebartva-file-transfer-producer",
            daemon=True,
        ).start()
        return descriptor

    def _produce(self, access: Access, transfer_id: str, source: BinaryIO) -> None:
        path = None
        try:
            path, output = self._partial()
            with self._lock:
                row = self._record(transfer_id)
            with output:
                size, digest = self._copy(
                    source,
                    output,
                    expected_size=None,
                    maximum=row["reservation"],
                    expected_sha256=None,
                    deadline=min(self.clock() + 300, _grant(access), row["expires"]),
                )
            with self._lock:
                current = self._record(transfer_id)
                if current is None or current["status"] != "preparing":
                    return
                if self.clock() >= min(_grant(access), current["expires"]):
                    raise TransferError("transfer_expired")
                self._replace(path, self._path(transfer_id))
                self._db.execute(
                    "UPDATE transfers SET status='ready',size=?,sha256=?,reservation=? WHERE id=?",
                    (size, digest, size, transfer_id),
                )
        except BaseException as error:  # noqa: BLE001 - recorded as a failed transfer
            code = (
                "too_large"
                if isinstance(error, TransferError) and error.code == "too_large"
                else "unavailable"
            )
            with self._lock:
                if not self._closed:
                    self._db.execute(
                        "UPDATE transfers SET status='failed',reservation=0,error=? "
                        "WHERE id=? AND status='preparing'",
                        (_failed(code), transfer_id),
                    )
        finally:
            with contextlib.suppress(Exception):
                source.close()
            if path is not None:
                path.unlink(missing_ok=True)
            with self._lock:
                self._producers.pop(transfer_id, None)

    def download(
        self,
        request: Request,
        destination: BinaryIO,
        *,
        on_admit: Callable[[float, Descriptor, int], None] | None = None,
    ) -> int:
        with self._lock:
            row, access, route = self._admit(request)
            if request.method != "GET" or row["direction"] != "download":
                raise TransferError("invalid_argument")
            if row["status"] != "ready":
                raise TransferError("transfer_not_ready")
            offset, length = (
                (route.offset, route.length)
                if route.offset is not None
                else (0, row["size"])
            )
            if route.offset is not None:
                self._descriptor(row).check_interval(offset, length)
            deadline = min(self.clock() + 300, _grant(access), row["expires"])
            if on_admit is not None:
                on_admit(deadline, self._descriptor(row), length)
            source = self._open(self._path(row["id"]))
            self._downloads += 1
        try:
            with source:
                source.seek(offset)
                remaining = length
                while remaining:
                    with self._lock:
                        if self._closing:
                            raise TransferError("unavailable")
                        current = self._record(row["id"])
                        if current is None or current["status"] != "ready":
                            raise TransferError("transfer_not_ready")
                    if self.clock() >= deadline:
                        raise TransferError("transfer_expired")
                    data = source.read(min(1024 * 1024, remaining))
                    if self._closing:
                        raise TransferError("unavailable")
                    if self.clock() >= deadline:
                        raise TransferError("transfer_expired")
                    if not data:
                        raise TransferError("unavailable")
                    destination.write(data)
                    remaining -= len(data)
            return length
        finally:
            with self._lock:
                self._downloads -= 1

    def consume_upload(
        self,
        access: Access,
        transfer_id: str,
        *,
        operation: str,
        context: Mapping[str, Any],
        consumer: Callable[[UploadSource], str],
        cancelled: threading.Event | None = None,
    ) -> str:
        if self.access != "read_write":
            raise TransferError("permission_denied")
        with self._lock:
            row = self._owner(access, self._record(transfer_id))
            if (
                row["direction"] != "upload"
                or row["operation"] != operation
                or row["context"] != self._json(context)
            ):
                raise TransferError("not_found")
            if (
                row["status"] == "claimed"
                or transfer_id in self._receivers
                or transfer_id in self._consumers
            ):
                raise TransferError("transfer_in_use")
            if row["status"] != "ready":
                raise TransferError("transfer_not_ready")
            self._db.execute(
                "UPDATE transfers SET status='claimed' WHERE id=?", (transfer_id,)
            )
            source = self._open(self._path(transfer_id))
            deadline = min(self.clock() + 300, _grant(access), row["expires"])
            self._consumers.add(transfer_id)

        def admit() -> None:
            if cancelled is not None and cancelled.is_set():
                raise TransferError("transfer_in_use")
            if self.clock() >= deadline:
                raise TransferError("transfer_expired")
            with self._lock:
                if self._closing:
                    raise TransferError("unavailable")
                current = self._record(transfer_id)
                if current is None or current["status"] != "claimed":
                    raise TransferError("transfer_in_use")

        try:
            # Exceptions retain claimed state; only provider proof may release it.
            # Do not re-admit a succeeded outcome after the provider already acted.
            with UploadSource(source, admit) as lease:
                try:
                    lease.admit()
                except TransferError:
                    # No callback ran, so no provider effect is possible. Restore
                    # staging (or expire it) without claiming an uncertain effect.
                    with self._lock:
                        if not self._closed:
                            self._db.execute(
                                "UPDATE transfers SET status='ready' WHERE id=? AND status='claimed'",
                                (transfer_id,),
                            )
                            self.cleanup()
                    raise
                outcome = consumer(lease)
            if outcome not in {"succeeded", "before_effect_failure", "uncertain"}:
                raise ValidationError("Invalid consumer outcome")
            with self._lock:
                self.cleanup()
                current = self._record(transfer_id)
                if current is None or current["status"] != "claimed":
                    return outcome
                if outcome == "succeeded":
                    self._db.execute(
                        "UPDATE transfers SET status='consumed',reservation=0 WHERE id=?",
                        (transfer_id,),
                    )
                    self._delete_bytes(transfer_id)
                elif outcome == "before_effect_failure":
                    self._db.execute(
                        "UPDATE transfers SET status='ready' WHERE id=?", (transfer_id,)
                    )
            return outcome
        finally:
            with self._lock:
                self._consumers.discard(transfer_id)

    def reconcile_upload(
        self,
        access: Access,
        transfer_id: str,
        *,
        operation: str,
        context: Mapping[str, Any],
        outcome: str,
    ) -> str:
        """Service-only proof of a claimed effect; never register as a general tool."""
        if self.access != "read_write":
            raise TransferError("permission_denied")
        if outcome not in {"succeeded", "before_effect_failure"}:
            raise ValidationError("Invalid reconciliation outcome")
        with self._lock:
            self.cleanup()
            row = self._owner(access, self._record(transfer_id))
            if (
                row["direction"] != "upload"
                or row["operation"] != operation
                or row["context"] != self._json(context)
            ):
                raise TransferError("not_found")
            if transfer_id in self._consumers:
                raise TransferError("transfer_in_use")
            if row["status"] != "claimed":
                raise TransferError("conflict")
            if outcome == "succeeded":
                self._db.execute(
                    "UPDATE transfers SET status='consumed',reservation=0 WHERE id=?",
                    (transfer_id,),
                )
                self._delete_bytes(transfer_id)
            else:
                try:
                    info = self._path(transfer_id).lstat()
                    valid = (
                        stat.S_ISREG(info.st_mode)
                        and info.st_uid == os.getuid()
                        and stat.S_IMODE(info.st_mode) == 0o600
                        and info.st_size == row["size"]
                    )
                except FileNotFoundError:
                    valid = False
                if valid:
                    with self._open(self._path(transfer_id)) as source:
                        digest = hashlib.file_digest(source, "sha256").digest()
                    valid = encode_sha256(digest) == row["sha256"]
                if valid:
                    self._db.execute(
                        "UPDATE transfers SET status='ready' WHERE id=?", (transfer_id,)
                    )
                else:
                    self._db.execute(
                        "UPDATE transfers SET status='failed',reservation=0,error=? WHERE id=?",
                        (
                            _failed(),
                            transfer_id,
                        ),
                    )
                    self._delete_bytes(transfer_id)
            return outcome

    def _delete_bytes(self, transfer_id: str) -> None:
        self._path(transfer_id).unlink(missing_ok=True)
        for path in self.directory.glob(f"{transfer_id}.chunk.*"):
            path.unlink(missing_ok=True)
        self._db.execute("DELETE FROM chunks WHERE transfer_id=?", (transfer_id,))

    def cleanup(self) -> None:
        """Call every 60 seconds from the host adapter; admission also calls this."""
        with self._lock:
            now = self.clock()
            for row in self._db.execute(
                "SELECT * FROM transfers WHERE expires<=?", (now,)
            ).fetchall():
                if row["status"] not in _TERMINAL:
                    self._db.execute(
                        "UPDATE transfers SET status='expired',reservation=0 WHERE id=?",
                        (row["id"],),
                    )
                    self._delete_bytes(row["id"])
                if row["expires"] + 3600 <= now:
                    self._delete_bytes(row["id"])
                    self._db.execute("DELETE FROM transfers WHERE id=?", (row["id"],))
