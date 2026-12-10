"""FastAPI and MCP2 adapters for the shared staging engine.

Install the ``adapters`` extra. MCP1 hosts are explicitly unsupported: they must
use their SDK-specific adapter rather than silently losing extension metadata.
The service owns operation schemas and supplies fresh Nebartva authority hooks.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import functools
import inspect
import io
import json
import logging
import math
import threading
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from typing import Any, BinaryIO, Literal

import anyio
from fastapi import FastAPI
from fastapi import Request as HTTPRequest
from fastapi.responses import JSONResponse, StreamingResponse
from jsonschema import Draft202012Validator
from mcp.server.context import HandlerResult, ServerRequestContext
from mcp.server.extension import Extension, ResourceBinding, ToolBinding
from mcp.server.mcpserver.resources import FunctionResource
from mcp_types import (
    CallToolRequestParams,
    CallToolResult,
    TextContent,
    ToolAnnotations,
)
from starlette.applications import Starlette
from starlette.routing import Route

from .contract import (
    CHUNK_SIZE_BYTES,
    EMPTY_SHA256,
    EXTENSION_ID,
    MAX_SAFE_INTEGER,
    Descriptor,
    ValidationError,
    hash_bytes,
    parse_route,
    validate_capability,
    validate_lifecycle_input,
    validate_prepare_upload,
    validate_signing_input,
)
from .store import Access, Binding, Request, Store, TransferError, UploadSource

HTTP_STATUS = {
    "invalid_argument": 400,
    "unauthenticated": 401,
    "permission_denied": 403,
    "not_found": 404,
    "transfer_not_ready": 409,
    "transfer_in_use": 409,
    "conflict": 409,
    "transfer_expired": 410,
    "too_large": 413,
    "quota_exceeded": 429,
    "unavailable": 503,
}
MESSAGES = {code: code.replace("_", " ").capitalize() for code in HTTP_STATUS}
_REQUEST_CANCELLED: contextvars.ContextVar[threading.Event | None] = (
    contextvars.ContextVar("file_transfer_request_cancelled", default=None)
)
USAGE_URI = "skill://nebartva/file-transfers"
USAGE = """# Nebartva file transfers

MCP carries metadata and domain operations. Full-file bytes move over attested
HTTPS directly between your machine and the resource service.

For uploads, call files_prepare_upload with the exact operation/context,
filename, media type, byte count and canonical unpadded base64url SHA-256.
Save the descriptor as transfer.json and run:

    nebartva-http upload --metadata transfer.json --file source

Then call the consuming domain tool with transfer_id. Uploading performs no
provider effect. Never automatically retry an uncertain provider mutation.

For downloads, call the domain read/export tool and save result_transfer.
Poll files_transfer_status while preparing, then run:

    nebartva-http download --metadata transfer.json --file destination

It verifies the file, then releases the transfer itself. Call
files_release_transfer only after downloading another way or with --keep, and
for an upload you abandon. Native previews remain supported; full files never
travel inside MCP arguments or results.
Token clients add --auth ilekun --ilekun-url URL --ilekun-token-file PATH
--server ALIAS. The private token file is sent only to Ilekun. Never publish
signatures or credentials. Local signing remains the default.
"""


def _failure(error: BaseException) -> tuple[int, dict[str, Any]]:
    code = (
        error.code
        if isinstance(error, TransferError)
        else "invalid_argument"
        if isinstance(error, ValidationError)
        else "unavailable"
    )
    if code not in HTTP_STATUS:
        code = "unavailable"
    return HTTP_STATUS[code], {
        "error": {
            "code": code,
            "message": MESSAGES[code],
            "retryable": code in {"quota_exceeded", "unavailable"},
        }
    }


def _json(value: Any) -> None:
    """Reject selector numbers that cannot roundtrip through all three SDKs."""
    if value is None or type(value) in {str, bool}:
        return
    if type(value) is int and -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
        return
    if isinstance(value, list):
        for item in value:
            _json(item)
        return
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        for item in value.values():
            _json(item)
        return
    raise ValidationError("Context and requirements must be JSON with safe integers")


@dataclass(frozen=True, slots=True)
class Resolution:
    context: Mapping[str, Any]
    requirement: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class Operation:
    id: str
    upload: bool
    download: bool
    max_file_bytes: int
    # Must reject every unknown field and canonicalize the resource selectors.
    resolve: Callable[[Mapping[str, Any]], Resolution]
    context_schema: Mapping[str, Any]


class _UploadBody:
    """Read ASGI bytes from a worker only after the store admits its request."""

    def __init__(
        self,
        request: HTTPRequest,
        loop: asyncio.AbstractEventLoop,
        clock: Callable[[], float],
    ):
        self.iterator = request.stream().__aiter__()
        self.loop = loop
        self.clock = clock
        self.deadline: float | None = None
        self.buffer = b""
        self.pending: Any = None

    def admit(self, deadline: float) -> None:
        self.deadline = deadline

    async def _read(self, size: int) -> bytes:
        chunks = []
        remaining = size
        while remaining:
            if not self.buffer:
                try:
                    self.buffer = await self.iterator.__anext__()
                except StopAsyncIteration:
                    break
                if (
                    not isinstance(self.buffer, bytes)
                    or len(self.buffer) > CHUNK_SIZE_BYTES + 1
                ):
                    raise TransferError("too_large")
                if not self.buffer:
                    continue
            value, self.buffer = self.buffer[:remaining], self.buffer[remaining:]
            chunks.append(value)
            remaining -= len(value)
        return b"".join(chunks)

    def read(self, size: int) -> bytes:
        if self.deadline is None or size < 0:
            raise TransferError("unavailable")
        timeout = self.deadline - self.clock()
        if timeout <= 0:
            raise TransferError("transfer_expired")
        self.pending = asyncio.run_coroutine_threadsafe(self._read(size), self.loop)
        try:
            return self.pending.result(timeout=timeout)
        except FutureTimeout:
            self.pending.cancel()
            raise TransferError("transfer_expired") from None
        finally:
            self.pending = None

    def abort(self) -> None:
        if self.pending is not None:
            self.pending.cancel()


class _DownloadBody:
    """Bounded queue: at most two 1MiB engine writes wait for the ASGI reader."""

    def __init__(self, loop: asyncio.AbstractEventLoop, clock: Callable[[], float]):
        self.loop = loop
        self.clock = clock
        self.queue: asyncio.Queue[bytes | BaseException | None] = asyncio.Queue(
            maxsize=2
        )
        self.admitted: asyncio.Future[tuple[Descriptor, int]] = loop.create_future()
        self.deadline: float | None = None
        self.cancelled = threading.Event()
        self.pending: Any = None

    def admit(self, deadline: float, descriptor: Descriptor, length: int) -> None:
        self.deadline = deadline

        def publish():
            if not self.admitted.done():
                self.admitted.set_result((descriptor, length))

        self.loop.call_soon_threadsafe(publish)

    def write(self, value: bytes) -> int:
        if self.deadline is None or self.cancelled.is_set():
            raise TransferError("unavailable")
        self.pending = asyncio.run_coroutine_threadsafe(
            self.queue.put(value), self.loop
        )
        try:
            self.pending.result(timeout=max(0, self.deadline - self.clock()))
            return len(value)
        except FutureTimeout:
            self.pending.cancel()
            raise TransferError("transfer_expired") from None
        finally:
            self.pending = None

    def abort(self) -> None:
        self.cancelled.set()
        if self.pending is not None:
            self.pending.cancel()

    async def stream(self) -> AsyncIterator[bytes]:
        try:
            while True:
                value = await self.queue.get()
                if value is None:
                    return
                if isinstance(value, BaseException):
                    raise TransferError("unavailable") from None
                yield value
        finally:
            self.abort()


McpAuthorize = Callable[[Any, Binding | None], Access | Awaitable[Access]]

# Tool descriptions, identical in every language.
PREPARE_UPLOAD_DESCRIPTION = (
    "Reserve an authorized file upload for one domain operation. Hash the source with "
    "canonical unpadded base64url SHA-256, then run nebartva-http upload --metadata "
    "transfer.json --file source. The provider effect needs a separate consuming tool; "
    "file bytes never travel in MCP."
)
STATUS_DESCRIPTION = (
    "Read the current state of a transfer owned by this verified agent session. "
    "Returns metadata only; bytes move with nebartva-http."
)
RELEASE_DESCRIPTION = (
    "Release owned file staging. Never deletes provider content, and works for owned "
    "downloads through read-only access."
)
LIFECYCLE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "transfer_id": {
            "type": "string",
            "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        }
    },
    "required": ["transfer_id"],
    "additionalProperties": False,
}
# Keywords that change resolution scope or point elsewhere; a context schema
# must be self-contained so it embeds in the upload schema unchanged.
REFERENCE_KEYWORDS = (
    "$ref",
    "$dynamicRef",
    "$id",
    "$dynamicAnchor",
    "$anchor",
    "$recursiveRef",
    "$recursiveAnchor",
)


def _annotations(read_only: bool, idempotent: bool) -> ToolAnnotations:
    return ToolAnnotations(
        read_only_hint=read_only,
        destructive_hint=False,
        idempotent_hint=idempotent,
        open_world_hint=False,
    )


class FileTransfersExtension(Extension):
    """Pass to MCPServer(extensions=[extension]); no new JSON-RPC methods."""

    identifier = EXTENSION_ID

    def __init__(
        self, store: Store, operations: list[Operation], *, authorize_mcp: McpAuthorize
    ):
        self.store = store
        self.authorize_mcp = authorize_mcp
        self.operations = {operation.id: operation for operation in operations}
        if len(self.operations) != len(operations) or any(
            not op.id
            or type(op.max_file_bytes) is not int
            or not 0 < op.max_file_bytes <= MAX_SAFE_INTEGER
            for op in operations
        ):
            raise ValidationError("Invalid operation registry")
        for operation in operations:
            schema = dict(operation.context_schema)
            if (
                schema.get("type") != "object"
                or schema.get("additionalProperties") is not False
            ):
                raise ValidationError(
                    "Operation context schema must be a strict object"
                )

            def check_references(value):
                if isinstance(value, dict):
                    if any(key in value for key in REFERENCE_KEYWORDS):
                        raise ValidationError(
                            "Context schemas must be self-contained and inline"
                        )
                    for nested in value.values():
                        check_references(nested)
                elif isinstance(value, list):
                    for nested in value:
                        check_references(nested)

            check_references(schema)
            Draft202012Validator.check_schema(schema)
        self._access: contextvars.ContextVar[Access] = contextvars.ContextVar(
            "file_transfer_access"
        )
        self._canonical: contextvars.ContextVar[tuple[Operation, Resolution]] = (
            contextvars.ContextVar("file_transfer_resolution")
        )

    async def aclose(self, *, timeout: float = 10.0) -> None:
        """Revoke admissions, drain cooperatively, retain ownership on timeout."""
        if (
            type(timeout) not in {int, float}
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("Shutdown timeout must be positive and finite")
        deadline = asyncio.get_running_loop().time() + timeout
        with anyio.CancelScope(shield=True):
            while True:
                try:
                    self.store.close()
                    return
                except TransferError as error:
                    if error.code != "transfer_in_use":
                        raise
                    remaining = deadline - asyncio.get_running_loop().time()
                    if remaining <= 0:
                        raise
                    await anyio.sleep(min(0.01, remaining))

    def settings(self) -> dict[str, Any]:
        upload = self.store.access == "read_write" and any(
            op.upload for op in self.operations.values()
        )
        result = {
            "role": "resource",
            "upload": upload,
            "download": any(op.download for op in self.operations.values()),
            "auth": "nebartva-request",
            "chunkSizeBytes": CHUNK_SIZE_BYTES,
            "maxFileBytes": self.store.limits.max_file_bytes,
            "tools": {
                "status": "files_transfer_status",
                "release": "files_release_transfer",
            },
        }
        if upload:
            result["tools"]["prepareUpload"] = "files_prepare_upload"
        validate_capability(result)
        return result

    def upload_input_schema(self, base: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """The published files_prepare_upload input schema (``base`` is ignored)."""
        operations = sorted(op.id for op in self.operations.values() if op.upload)
        return {
            "type": "object",
            "properties": {
                "operation": {"type": "string", "enum": operations},
                "context": {"type": "object"},
                "filename": {"type": "string", "minLength": 1, "maxLength": 255},
                "mime_type": {"type": "string"},
                "size_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": self.store.limits.max_file_bytes,
                },
                "sha256": {
                    "type": "string",
                    "minLength": 43,
                    "maxLength": 43,
                    "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$",
                },
            },
            "required": ["operation", "context", "filename", "mime_type", "size_bytes", "sha256"],
            "additionalProperties": False,
            "allOf": [
                {
                    "if": {"properties": {"operation": {"const": op}}, "required": ["operation"]},
                    "then": {
                        "properties": {"context": dict(self.operations[op].context_schema)}
                    },
                }
                for op in operations
            ],
        }

    def tool_input_schema(self, name: str) -> dict[str, Any] | None:
        """The published input schema of one lifecycle tool."""
        if name == "files_prepare_upload":
            return self.upload_input_schema()
        if name in {"files_transfer_status", "files_release_transfer"}:
            return json.loads(json.dumps(LIFECYCLE_SCHEMA))
        return None

    def _resolve(
        self, operation: str, context: Mapping[str, Any], direction: str
    ) -> tuple[Operation, Resolution]:
        op = self.operations.get(operation)
        if op is None or not getattr(op, direction):
            raise ValidationError("Unknown transfer operation")
        _json(dict(context))
        if not Draft202012Validator(dict(op.context_schema)).is_valid(dict(context)):
            raise ValidationError("Context does not match the operation schema")
        result = op.resolve(context)
        if (
            not isinstance(result, Resolution)
            or not isinstance(result.context, Mapping)
            or not isinstance(result.requirement, Mapping)
        ):
            raise ValidationError("Operation did not resolve canonical context")
        _json(dict(result.context))
        _json(dict(result.requirement))
        return op, result

    async def _authorize(self, request: Any, binding: Binding | None) -> Access:
        try:
            result = await anyio.to_thread.run_sync(
                functools.partial(self.authorize_mcp, request, binding)
            )
            access = await result if inspect.isawaitable(result) else result
            self.store._check_access(access)
            return access
        except TransferError:
            raise
        except Exception:  # noqa: BLE001 - authority and cleanup boundary
            raise TransferError("unavailable") from None

    async def intercept_tool_call(
        self,
        params: CallToolRequestParams,
        ctx: ServerRequestContext[Any, Any],
        call_next: Any,
    ) -> HandlerResult:
        # Stateful MCP2 dispatch tasks may inherit the initialization request's
        # ContextVars. Bind cancellation to this message's actual HTTP scope.
        scope = getattr(getattr(ctx, "request", None), "scope", {})
        event = scope.get("nebartva.file_transfer_cancelled")
        reset = _REQUEST_CANCELLED.set(
            event if isinstance(event, threading.Event) else None
        )
        try:
            return await self._intercept_tool_call(params, ctx, call_next)
        finally:
            _REQUEST_CANCELLED.reset(reset)

    async def _intercept_tool_call(
        self,
        params: CallToolRequestParams,
        ctx: ServerRequestContext[Any, Any],
        call_next: Any,
    ) -> HandlerResult:
        names = {
            "files_prepare_upload",
            "files_transfer_status",
            "files_release_transfer",
        }
        if params.name not in names:
            return await call_next(ctx)
        canonical_token = None
        access_token = None
        try:
            arguments = params.arguments or {}
            if params.name == "files_prepare_upload":
                if not self.settings()["upload"]:
                    raise TransferError("permission_denied")
                validate_prepare_upload(arguments)
                op, resolution = self._resolve(
                    arguments["operation"], arguments["context"], "upload"
                )
                binding = Binding(
                    "", "upload", op.id, resolution.context, resolution.requirement
                )
                canonical_token = self._canonical.set((op, resolution))
            else:
                validate_lifecycle_input(arguments)
                binding = await anyio.to_thread.run_sync(
                    self.store.binding_for_authorization, arguments["transfer_id"]
                )
            access = await self._authorize(ctx, binding)
            access_token = self._access.set(access)
            return await call_next(ctx)
        except Exception as error:  # noqa: BLE001 - sanitize transport and authority failures
            _, envelope = _failure(error)
            return CallToolResult(
                content=[TextContent(text=json.dumps(envelope))],
                structuredContent=envelope,
                isError=True,
            )
        finally:
            if access_token is not None:
                self._access.reset(access_token)
            if canonical_token is not None:
                self._canonical.reset(canonical_token)

    def tools(self) -> tuple[ToolBinding, ...]:
        def sanitized(function):
            # MCP2 catches function exceptions before extension interceptors can
            # see them. Return the contract envelope at the function boundary.
            @functools.wraps(function)
            async def wrapped(*args, **kwargs):
                try:
                    return await function(*args, **kwargs)
                except Exception as error:  # noqa: BLE001 - public tool boundary
                    _, envelope = _failure(error)
                    return CallToolResult(
                        content=[TextContent(text=json.dumps(envelope))],
                        structuredContent=envelope,
                        isError=True,
                    )

            return wrapped

        @sanitized
        async def files_prepare_upload(
            operation: str,
            context: dict[str, Any],
            filename: str,
            mime_type: str,
            size_bytes: int,
            sha256: str,
        ) -> dict[str, Any]:
            op, resolution = self._canonical.get()
            descriptor = await anyio.to_thread.run_sync(
                functools.partial(
                    self.store.prepare_upload,
                    self._access.get(),
                    operation=op.id,
                    context=resolution.context,
                    requirement=resolution.requirement,
                    filename=filename,
                    mime_type=mime_type,
                    size_bytes=size_bytes,
                    sha256=sha256,
                    domain_max_bytes=op.max_file_bytes,
                )
            )
            return descriptor.to_dict()

        @sanitized
        async def files_transfer_status(transfer_id: str) -> dict[str, Any]:
            descriptor = await anyio.to_thread.run_sync(
                self.store.status, self._access.get(), transfer_id
            )
            return descriptor.to_dict()

        @sanitized
        async def files_release_transfer(transfer_id: str) -> dict[str, Any]:
            return await anyio.to_thread.run_sync(
                self.store.release, self._access.get(), transfer_id
            )

        tools = []
        if self.settings()["upload"]:
            files_prepare_upload.__annotations__["operation"] = Literal[
                tuple(op.id for op in self.operations.values() if op.upload)
            ]
            tools.append(
                ToolBinding(
                    files_prepare_upload,
                    meta={EXTENSION_ID: {"kind": "prepare-upload"}},
                    kwargs={
                        "description": PREPARE_UPLOAD_DESCRIPTION,
                        "annotations": _annotations(False, False),
                    },
                )
            )
        tools.extend(
            [
                ToolBinding(
                    files_transfer_status,
                    meta={EXTENSION_ID: {"kind": "status"}},
                    kwargs={
                        "description": STATUS_DESCRIPTION,
                        "annotations": _annotations(True, True),
                    },
                ),
                ToolBinding(
                    files_release_transfer,
                    meta={EXTENSION_ID: {"kind": "release"}},
                    kwargs={
                        "description": RELEASE_DESCRIPTION,
                        "annotations": _annotations(False, True),
                    },
                ),
            ]
        )
        return tuple(tools)

    def resources(self) -> tuple[ResourceBinding, ...]:
        # Like all resources/read, this static companion skill is protected by
        # the host's existing MCP authentication middleware.
        def usage() -> str:
            return USAGE

        return (
            ResourceBinding(
                FunctionResource.from_function(
                    usage,
                    USAGE_URI,
                    name="file_transfers_usage",
                    mime_type="text/markdown",
                )
            ),
        )

    async def prepare_download(
        self,
        request: Any,
        *,
        operation: str,
        context: Mapping[str, Any],
        filename: str,
        mime_type: str,
        source: BinaryIO,
    ) -> Descriptor:
        op, resolution = self._resolve(operation, context, "download")
        access = await self._authorize(
            request,
            Binding("", "download", op.id, resolution.context, resolution.requirement),
        )
        return await anyio.to_thread.run_sync(
            functools.partial(
                self.store.prepare_download,
                access,
                operation=op.id,
                context=resolution.context,
                requirement=resolution.requirement,
                filename=filename,
                mime_type=mime_type,
                source=source,
                domain_max_bytes=op.max_file_bytes,
            )
        )

    async def consume_upload(
        self,
        request: Any,
        transfer_id: str,
        *,
        operation: str,
        context: Mapping[str, Any],
        consumer: Callable[[UploadSource], str],
    ) -> str:
        if not self.settings()["upload"]:
            raise TransferError("permission_denied")
        op, resolution = self._resolve(operation, context, "upload")
        binding = await anyio.to_thread.run_sync(
            self.store.binding_for_authorization, transfer_id
        )
        access = await self._authorize(request, binding)
        if (
            binding is None
            or binding.operation != op.id
            or dict(binding.context) != dict(resolution.context)
            or dict(binding.requirement) != dict(resolution.requirement)
        ):
            raise TransferError("not_found")
        cancelled = _REQUEST_CANCELLED.get() or threading.Event()
        try:
            return await anyio.to_thread.run_sync(
                functools.partial(
                    self.store.consume_upload,
                    access,
                    transfer_id,
                    operation=op.id,
                    context=resolution.context,
                    consumer=consumer,
                    cancelled=cancelled,
                ),
                abandon_on_cancel=True,
            )
        except BaseException:
            cancelled.set()
            raise

    async def reconcile_upload(
        self,
        request: Any,
        transfer_id: str,
        *,
        operation: str,
        context: Mapping[str, Any],
        outcome: str,
    ) -> str:
        """Service-only reconciliation after proof in the existing mutation ledger."""
        if not self.settings()["upload"]:
            raise TransferError("permission_denied")
        op, resolution = self._resolve(operation, context, "upload")
        binding = await anyio.to_thread.run_sync(
            self.store.binding_for_authorization, transfer_id
        )
        access = await self._authorize(request, binding)
        if (
            binding is None
            or binding.operation != op.id
            or dict(binding.context) != dict(resolution.context)
            or dict(binding.requirement) != dict(resolution.requirement)
        ):
            raise TransferError("not_found")
        return await anyio.to_thread.run_sync(
            functools.partial(
                self.store.reconcile_upload,
                access,
                transfer_id,
                operation=op.id,
                context=resolution.context,
                outcome=outcome,
            )
        )


MAX_BUFFERED_UPLOADS = 16
"""Upload bodies one registration holds in memory while their digest is authorized."""

UPLOAD_BUFFER_WINDOW_SECONDS = 30
"""Bound on an unauthorized body's arrival; it outlives its attestation anyway."""


async def _buffer_body(request: HTTPRequest, slots: asyncio.Semaphore) -> bytes:
    """Read one bounded body before authorization so its digest can be checked.

    Nothing about the transfer is consulted, so the bound and the outcome are
    the same for every transfer ID.
    """
    lengths = request.headers.getlist("content-length")
    if len(lengths) == 1 and lengths[0].isdigit() and int(lengths[0]) > CHUNK_SIZE_BYTES:
        raise TransferError("too_large")
    if slots.locked():
        raise TransferError("unavailable")
    async with slots:
        parts: list[bytes] = []
        size = 0
        try:
            async with asyncio.timeout(UPLOAD_BUFFER_WINDOW_SECONDS):
                async for part in request.stream():
                    size += len(part)
                    if size > CHUNK_SIZE_BYTES:
                        raise TransferError("too_large")
                    parts.append(part)
        except TimeoutError:
            raise TransferError("invalid_argument") from None
        return b"".join(parts)


def register_fastapi(app: FastAPI, extension: FileTransfersExtension) -> None:
    """Register transfers on FastAPI, preserving the host's existing lifespan."""
    register_starlette(app, extension)


def register_starlette(app: Starlette, extension: FileTransfersExtension) -> None:
    """Register before MCP mounts and after configuring the application's lifespan.

    The authority compares the agent's signed body digest with the digest
    observed here; nothing is read from the attestation. A whole-file PUT to a
    known upload is bound to the digest reserved by files_prepare_upload, which
    the agent also signed, and its streamed bytes are verified before any
    effect. Other PUT bodies are at most one chunk: they are buffered and bound
    to the digest of the bytes actually received.
    """
    store = extension.store
    slots = asyncio.Semaphore(MAX_BUFFERED_UPLOADS)

    async def transfer(request: HTTPRequest):
        try:
            headers = request.scope.get("headers", [])
            attestations = [
                value for key, value in headers if key.lower() == b"nebartva-request"
            ]
            if (
                len(attestations) != 1
                or not attestations[0]
                or attestations[0].strip() != attestations[0]
                or b"," in attestations[0]
            ):
                raise TransferError("unauthenticated")
            if any(
                key.lower() in {b"authorization", b"proxy-authorization", b"cookie", b"agent-session"}
                for key, _ in headers
            ):
                raise TransferError("unauthenticated")
            if any(key.lower() == b"range" for key, _ in headers):
                raise ValidationError("Range is not supported")
            raw_path = request.scope.get("raw_path")
            if not isinstance(raw_path, bytes):
                raise ValidationError("Exact ingress path is required")
            path = raw_path.decode("ascii")
            query = request.scope.get("query_string", b"").decode("ascii")
            path_query = path + ("?" + query if query else "")
            route = parse_route(request.method, path_query)
            # One Content-Type and Idempotency-Key at most; a comma means
            # repeated values joined by a framework.
            for name in (b"content-type", b"idempotency-key"):
                values = [value for key, value in headers if key.lower() == name]
                if len(values) > 1 or (values and b"," in values[0]):
                    raise ValidationError("Repeated request header")
            digest = EMPTY_SHA256
            buffered: bytes | None = None
            if request.method == "PUT":
                reserved = None
                if route.action == "content":
                    reserved = await asyncio.to_thread(
                        store.reserved_upload_digest, route.transfer_id
                    )
                if reserved is not None:
                    digest = reserved
                else:
                    buffered = await _buffer_body(request, slots)
                    digest = hash_bytes(buffered)
            data = {
                "server": store.service_id,
                "method": request.method,
                "path_query": path_query,
                "content_type": request.headers.get("content-type", ""),
                "body_sha256": digest,
            }
            if "idempotency-key" in request.headers:
                data["idempotency_key"] = request.headers["idempotency-key"]
            validate_signing_input(data)
            observed = Request(
                request.method,
                path_query,
                digest,
                attestations[0].decode("ascii"),
                content_type=data["content_type"],
                idempotency_key=data.get("idempotency_key"),
            )
            loop = asyncio.get_running_loop()
            if buffered is not None:
                descriptor = await asyncio.to_thread(
                    store.receive, observed, io.BytesIO(buffered)
                )
                return JSONResponse(
                    descriptor.to_dict(), headers={"Cache-Control": "no-store"}
                )
            if request.method in {"PUT", "POST"}:
                source = _UploadBody(request, loop, store.clock)
                method = store.receive if request.method == "PUT" else store.complete
                try:
                    descriptor = await asyncio.to_thread(
                        functools.partial(
                            method, observed, source, on_admit=source.admit
                        )
                    )
                finally:
                    source.abort()
                return JSONResponse(
                    descriptor.to_dict(), headers={"Cache-Control": "no-store"}
                )
            sink = _DownloadBody(loop, store.clock)

            async def produce():
                try:
                    await asyncio.to_thread(
                        functools.partial(
                            store.download, observed, sink, on_admit=sink.admit
                        )
                    )
                except Exception as error:  # noqa: BLE001 - sanitize transport and authority failures
                    if not sink.admitted.done():
                        sink.admitted.set_exception(error)
                    else:
                        await sink.queue.put(error)
                finally:
                    # admit() publishes through call_soon_threadsafe; let that
                    # callback run before deciding the stream ended cleanly
                    # (a zero-byte download writes nothing).
                    for _ in range(100):
                        if sink.admitted.done():
                            break
                        await asyncio.sleep(0)
                    if (
                        sink.admitted.done()
                        and not sink.admitted.cancelled()
                        and sink.admitted.exception() is None
                        and not sink.cancelled.is_set()
                    ):
                        await sink.queue.put(None)

            task = asyncio.create_task(produce())
            try:
                descriptor, length = await sink.admitted
            except BaseException:
                sink.abort()
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
                raise

            async def stream():
                try:
                    async for value in sink.stream():
                        yield value
                finally:
                    sink.abort()
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task

            return StreamingResponse(
                stream(),
                media_type="application/octet-stream",
                headers={
                    "Cache-Control": "no-store",
                    "Content-Length": str(length),
                    "X-Content-Type-Options": "nosniff",
                },
            )
        except Exception as error:  # noqa: BLE001 - sanitize transport and authority failures
            status, envelope = _failure(error)
            return JSONResponse(
                envelope,
                status_code=status,
                headers={
                    "Cache-Control": "no-store",
                    **(
                        {"Retry-After": "2"}
                        if envelope["error"]["code"] == "transfer_not_ready"
                        else {}
                    ),
                },
            )

    route = Route(
        "/mcp/transfers/{transfer_path:path}",
        transfer,
        methods=["GET", "PUT", "POST", "DELETE", "PATCH", "HEAD", "OPTIONS"],
        include_in_schema=False,
    )
    app.router.routes.insert(0, route)
    previous = app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def lifespan(application: Starlette):
        async def cleanup():
            while True:
                await asyncio.sleep(60)
                try:
                    await asyncio.to_thread(store.cleanup)
                except Exception:  # noqa: BLE001 - authority and cleanup boundary
                    logging.getLogger(__name__).warning(
                        "File-transfer cleanup unavailable"
                    )

        async with previous(application):
            task = asyncio.create_task(cleanup())
            try:
                yield
            finally:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    app.router.lifespan_context = lifespan


class CapabilityPreservingASGI:
    """Restore private extension settings dropped by MCP2's legacy wire sieve.

    This wrapper never rewrites incoming bytes. It inspects at most 64 KiB of
    request metadata and buffers at most 256 KiB of initialization or 8 MiB of
    tool listings, adding the operation-bound context schemas. Hosts retain
    existing MCP authentication middleware around this transport.
    """

    def __init__(
        self,
        app: Any,
        extension: FileTransfersExtension | None = None,
        *,
        extensions: Mapping[str, Mapping[str, Any]] | None = None,
    ):
        self.app = app
        self.extension = extension
        # Hosts explicitly supply other static extension settings lost by the
        # legacy MCP wire sieve. Never let them override transfer policy.
        self.extensions = json.loads(json.dumps(dict(extensions or {})))
        if EXTENSION_ID in self.extensions:
            raise ValueError("Transfer settings must come from FileTransfersExtension")

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        cancelled = threading.Event()
        request_token = _REQUEST_CANCELLED.set(cancelled)
        scope = dict(scope, **{"nebartva.file_transfer_cancelled": cancelled})
        request_body = bytearray()
        initializing = False
        listing_tools = False
        capture_request = True
        response_start = None
        response_body = bytearray()
        body_complete = False
        disconnect_send, disconnect_receive = anyio.create_memory_object_stream(1)

        async def watch_disconnect():
            # Start only after the application consumed the final request-body
            # message. Never pre-read upload bytes or compete for body reads.
            while True:
                event = await receive()
                if event.get("type") == "http.disconnect":
                    cancelled.set()
                await disconnect_send.send(event)
                if event.get("type") == "http.disconnect":
                    return

        async def observe_receive():
            nonlocal initializing, listing_tools, capture_request, body_complete
            event = (
                await disconnect_receive.receive() if body_complete else await receive()
            )
            if (
                event.get("type") == "http.request"
                and not event.get("more_body", False)
                and not body_complete
            ):
                body_complete = True
                tasks.start_soon(watch_disconnect)
            if event.get("type") == "http.disconnect":
                cancelled.set()
            if event.get("type") == "http.request" and capture_request:
                chunk = event.get("body", b"")
                if len(request_body) + len(chunk) <= 65536:
                    request_body.extend(chunk)
                    if not event.get("more_body", False):
                        try:
                            message = json.loads(request_body)
                            initializing = (
                                isinstance(message, dict)
                                and message.get("method") == "initialize"
                            )
                            listing_tools = (
                                isinstance(message, dict)
                                and message.get("method") == "tools/list"
                            )
                        except (ValueError, UnicodeError):
                            pass
                else:
                    request_body.clear()
                    capture_request = False
            return event

        def patch(payload: Any) -> Any:
            if (
                isinstance(payload, dict)
                and isinstance(payload.get("result"), dict)
                and isinstance(payload["result"].get("capabilities"), dict)
            ):
                result = payload["result"]
                if "protocolVersion" in result and "serverInfo" in result:
                    extensions = result["capabilities"].setdefault("extensions", {})
                    extensions.update(self.extensions)
                    if self.extension is not None:
                        extensions[EXTENSION_ID] = self.extension.settings()
            if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
                for tool in payload["result"].get("tools", []):
                    schema = (
                        self.extension.tool_input_schema(tool.get("name"))
                        if self.extension is not None and isinstance(tool, dict)
                        else None
                    )
                    if schema is not None:
                        tool["inputSchema"] = schema
            return payload

        async def observe_send(event):
            nonlocal response_start
            if (
                event.get("type") == "http.response.start"
                and (initializing or listing_tools)
                and event.get("status") == 200
            ):
                response_start = dict(event)
                return
            if event.get("type") != "http.response.body" or response_start is None:
                await send(event)
                return
            response_body.extend(event.get("body", b""))
            if len(response_body) > (262144 if initializing else 8388608):
                raise RuntimeError("MCP metadata exceeds extension wrapper limit")
            if event.get("more_body", False):
                return
            content_type = dict(response_start.get("headers", [])).get(
                b"content-type", b""
            )
            if content_type.startswith(b"application/json"):
                output = json.dumps(
                    patch(json.loads(response_body)), separators=(",", ":")
                ).encode()
            elif content_type.startswith(b"text/event-stream"):
                lines = []
                for line in bytes(response_body).splitlines(keepends=True):
                    if line.startswith(b"data:"):
                        ending = (
                            b"\r\n"
                            if line.endswith(b"\r\n")
                            else b"\n"
                            if line.endswith(b"\n")
                            else b""
                        )
                        line = (
                            b"data: "
                            + json.dumps(
                                patch(json.loads(line[5:].strip())),
                                separators=(",", ":"),
                            ).encode()
                            + ending
                        )
                    lines.append(line)
                output = b"".join(lines)
            else:
                output = bytes(response_body)
            response_start["headers"] = [
                (key, value)
                for key, value in response_start.get("headers", [])
                if key.lower() != b"content-length"
            ] + [(b"content-length", str(len(output)).encode())]
            await send(response_start)
            await send(
                {"type": "http.response.body", "body": output, "more_body": False}
            )

        try:
            async with (
                disconnect_send,
                disconnect_receive,
                anyio.create_task_group() as tasks,
            ):
                await self.app(scope, observe_receive, observe_send)
                tasks.cancel_scope.cancel()
        except BaseException:
            # MCP2 may retain an independent tool task after its HTTP handler
            # unwinds. Its inherited event must invalidate provider admission.
            cancelled.set()
            raise
        finally:
            _REQUEST_CANCELLED.reset(request_token)
