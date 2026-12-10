"""Framework-neutral request facts, the observed request, and discovery."""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import AsyncIterable, AsyncIterator, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from ._errors import ResourceError
from ._types import BODY_SHA256, JSONValue, strict_loads

ATTESTATION_HEADER = "nebartva-request"
SELECTED_HEADERS = ("content-type", "idempotency-key")
# Relayed attestations are at most 32 KiB; anything above twice that is refused.
MAXIMUM_ATTESTATION_BYTES = 64 * 1024
MAXIMUM_PATH_QUERY = 4096
MAXIMUM_HEADER_VALUE = 512
MAXIMUM_IDEMPOTENCY_KEY = 256
# Credentials refused alongside an attestation with ``reject_other_credentials``.
OTHER_CREDENTIALS = ("authorization", "cookie", "agent-session")
DEFAULT_MCP_PATHS = frozenset({"/mcp", "/mcp/"})
BASE_DISCOVERY_METHODS = frozenset(
    {
        "initialize",
        "server/discover",
        "tools/list",
        "skills/list",
        "ping",
        "notifications/initialized",
    }
)
JSONRPC_MEMBERS = frozenset({"jsonrpc", "id", "method", "params"})
_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_METHOD = re.compile(r"[A-Z]{1,16}", re.ASCII)


def routing_path(path: str, mount_prefix: str | None = None) -> str:
    """``path`` with the mount prefix the app is mounted under removed.

    The rule is the same in every package. An absent, empty, or ``/`` prefix
    names no mount and leaves ``path`` alone. Otherwise the prefix is reduced
    to one leading ``/`` with no trailing ``/``: ``path`` equal to it routes to
    ``/``, a ``/`` after it strips the prefix, and anything else is a wiring
    mismatch that leaves ``path`` unchanged rather than a client error. Never
    pass a prefix read from a client header: it is deployment configuration.
    """
    if not mount_prefix or mount_prefix == "/":
        return path
    prefix = "/" + mount_prefix.strip("/")
    if path == prefix:
        return "/"
    if path.startswith(prefix) and path[len(prefix)] == "/":
        return path[len(prefix) :]
    return path


def body_digest(body: bytes) -> str:
    """The unpadded base64url SHA-256 of ``body``."""
    return base64.urlsafe_b64encode(hashlib.sha256(body).digest()).decode("ascii").rstrip("=")


@dataclass(frozen=True, slots=True)
class RequestFacts:
    """What a framework received, before any decision.

    ``target`` is the request target exactly as received (raw path, then
    ``?`` and the raw query); ``path`` is the decoded path, including the mount
    prefix when there is one; ``mount_prefix`` is the prefix the application is
    mounted under, deployment configuration and never client-controlled. MCP-
    ness and discovery classify on :attr:`routing_path`, ``path`` with that
    prefix removed, while the attestation binds ``target``. ``headers`` are
    ``(name, value)`` pairs in received order. Supply either ``body`` or a
    precomputed ``body_sha256``; with the digest, the caller must hash the
    bytes it then consumes and abort before any effect when they differ.
    """

    method: str
    target: str
    path: str
    headers: Sequence[tuple[str, str]] = ()
    body: bytes = b""
    body_sha256: str | None = None
    mount_prefix: str | None = None

    @property
    def routing_path(self) -> str:
        """``path`` with :attr:`mount_prefix` removed, as the app's router sees it."""
        return routing_path(self.path, self.mount_prefix)

    @classmethod
    def from_asgi(
        cls, scope: Mapping[str, Any], body: bytes = b"", *, body_sha256: str | None = None
    ) -> RequestFacts:
        """Facts for an ASGI HTTP scope. Header values are decoded as Latin-1.

        A target that is not ASCII is ``request_invalid`` (400).
        """
        path = scope.get("path", "/")
        raw_path = scope.get("raw_path")
        try:
            target = (
                raw_path.decode("ascii")
                if isinstance(raw_path, bytes | bytearray)
                else quote(path, safe="/:@!$&'()*+,;=-._~")
            )
            query = bytes(scope.get("query_string", b"")).decode("ascii")
        except UnicodeDecodeError:
            raise ResourceError(400, "request_invalid", detail="request target") from None
        if query:
            target += "?" + query
        headers = tuple(
            (bytes(name).decode("latin-1"), bytes(value).decode("latin-1"))
            for name, value in scope.get("headers", ())
        )
        prefix = scope.get("root_path")
        prefix = prefix if isinstance(prefix, str) and prefix.strip("/") else None
        return cls(
            method=str(scope.get("method", "GET")),
            target=target,
            path=path,
            headers=headers,
            body=body,
            body_sha256=body_sha256,
            mount_prefix=prefix,
        )

    def header_values(self, name: str) -> list[str]:
        """Every value of ``name`` (case-insensitive) in received order."""
        lower = name.lower()
        return [value for key, value in self.headers if key.lower() == lower]


@dataclass(frozen=True, slots=True)
class ObservedRequest:
    """The request binding sent to the authority."""

    method: str
    path_query: str
    headers: Mapping[str, str]
    body_sha256: str
    idempotency_key: str | None = None

    def wire(self) -> dict[str, JSONValue]:
        value: dict[str, JSONValue] = {
            "method": self.method,
            "path_query": self.path_query,
            "headers": dict(self.headers),
            "body_sha256": self.body_sha256,
        }
        if self.idempotency_key is not None:
            value["idempotency_key"] = self.idempotency_key
        return value


def single_header(facts: RequestFacts, name: str) -> str | None:
    """The one value of ``name``, or ``None``. Repeated, empty, or padded is
    ``headers_invalid`` (401)."""
    values = facts.header_values(name)
    if len(values) > 1 or (values and (not values[0] or values[0] != values[0].strip(" \t"))):
        raise ResourceError(401, "headers_invalid")
    return values[0] if values else None


def _visible_ascii(value: str) -> bool:
    return all("\x21" <= character <= "\x7e" for character in value)


def observe(
    facts: RequestFacts,
    *,
    attestation: str | None = None,
    reject_other_credentials: bool = False,
) -> tuple[str, ObservedRequest]:
    """Extract the attestation and build the observed request. Pure.

    ``attestation`` replaces the ``Nebartva-Request`` header (which is then
    ignored), for a request that carries one attestation per needed grant.
    A missing or empty attestation is 401 ``attestation_required``; then, with
    ``reject_other_credentials``, an ``Authorization``, ``Cookie``, or
    ``Agent-Session`` header is 401 ``headers_invalid``; a repeated, padded,
    oversized (over 64 KiB), or comma-joined attestation, or an empty,
    repeated, or padded selected header, is 401 ``headers_invalid``; a binding
    the authority would refuse (method, target, header length, digest) is 400
    ``request_invalid``.
    """
    if attestation is None:
        attestation = single_header(facts, ATTESTATION_HEADER)
        if attestation is None:
            raise ResourceError(401, "attestation_required")
    elif not attestation:
        raise ResourceError(401, "attestation_required")
    if reject_other_credentials and any(facts.header_values(name) for name in OTHER_CREDENTIALS):
        raise ResourceError(401, "headers_invalid")
    if (
        len(attestation.encode("utf-8", "surrogatepass")) > MAXIMUM_ATTESTATION_BYTES
        or "," in attestation
        or attestation != attestation.strip(" \t")
    ):
        raise ResourceError(401, "headers_invalid")
    selected = {
        name: value
        for name in SELECTED_HEADERS
        if (value := single_header(facts, name)) is not None
    }
    raw_path, _, query = facts.target.partition("?")
    path_query = raw_path + ("?" + query if query else "")
    if facts.body_sha256 is not None:
        if facts.body:
            raise ValueError("RequestFacts carries both a body and a precomputed body_sha256")
        digest = facts.body_sha256
    else:
        digest = body_digest(facts.body)
    if (
        _METHOD.fullmatch(facts.method) is None
        or not 0 < len(path_query) <= MAXIMUM_PATH_QUERY
        or not path_query.startswith("/")
        or not _visible_ascii(path_query)
        or "#" in path_query
        or _PERCENT.search(path_query) is not None
        or any(
            len(value) > MAXIMUM_HEADER_VALUE or "\r" in value or "\n" in value
            for value in selected.values()
        )
        or len(selected.get("idempotency-key", "")) > MAXIMUM_IDEMPOTENCY_KEY
        or BODY_SHA256.fullmatch(digest) is None
    ):
        raise ResourceError(400, "request_invalid")
    observed = ObservedRequest(
        method=facts.method,
        path_query=path_query,
        headers=selected,
        body_sha256=digest,
        idempotency_key=selected.get("idempotency-key"),
    )
    return attestation, observed


@dataclass(frozen=True, slots=True)
class JsonRpcCall:
    """One strictly parsed JSON-RPC 2.0 request object (never a batch)."""

    method: str
    params: Mapping[str, JSONValue] | None
    id: JSONValue = None
    has_id: bool = False

    @property
    def tool_name(self) -> str | None:
        """``params.name`` of a ``tools/call``."""
        if self.method != "tools/call" or self.params is None:
            return None
        name = self.params.get("name")
        return name if isinstance(name, str) else None

    @property
    def arguments(self) -> Mapping[str, JSONValue] | None:
        """``params.arguments`` of a ``tools/call`` when it is an object."""
        if self.method != "tools/call" or self.params is None:
            return None
        arguments = self.params.get("arguments")
        return arguments if isinstance(arguments, dict) else None


def parse_jsonrpc(body: bytes) -> JsonRpcCall | None:
    """Parse one JSON-RPC 2.0 object, or return ``None``.

    Batches, duplicate members at any depth, members other than ``jsonrpc``,
    ``id``, ``method``, and ``params``, non-string methods, and non-object
    ``params`` all return ``None``.
    """
    if not body:
        return None
    try:
        value = strict_loads(body)
    except ValueError:
        return None
    if (
        not isinstance(value, dict)
        or not set(value) <= JSONRPC_MEMBERS
        or value.get("jsonrpc") != "2.0"
        or not isinstance(value.get("method"), str)
        or ("params" in value and not isinstance(value["params"], dict))
    ):
        return None
    return JsonRpcCall(value["method"], value.get("params"), value.get("id"), "id" in value)


@dataclass(frozen=True, slots=True)
class DiscoveryOptions:
    """Which requests are grant-free MCP discovery.

    ``paths`` replaces the default MCP paths. ``extra_methods`` adds methods
    (for example ``prompts/list``). ``get_is_discovery`` treats a ``GET``
    with an empty body on an MCP path (an SSE stream) as discovery.
    """

    paths: Collection[str] = field(default=DEFAULT_MCP_PATHS)
    extra_methods: Collection[str] = frozenset()
    get_is_discovery: bool = False

    @classmethod
    def build(
        cls,
        *,
        paths: Iterable[str] | None = None,
        extra_methods: Iterable[str] = (),
        get_is_discovery: bool = False,
    ) -> DiscoveryOptions:
        return cls(
            frozenset(DEFAULT_MCP_PATHS if paths is None else paths),
            frozenset(extra_methods),
            get_is_discovery,
        )


DEFAULT_DISCOVERY = DiscoveryOptions()


def call_is_discovery(
    method: str, path: str, body: bytes, call: JsonRpcCall | None, options: DiscoveryOptions
) -> bool:
    if path not in options.paths:
        return False
    if method == "GET":
        return options.get_is_discovery and not body
    if method != "POST" or call is None:
        return False
    if call.method in BASE_DISCOVERY_METHODS or call.method in options.extra_methods:
        return True
    if call.method == "resources/read" and call.params is not None:
        uri = call.params.get("uri")
        return isinstance(uri, str) and uri.startswith("skill://")
    return False


def is_discovery(
    method: str, path: str, body: bytes, options: DiscoveryOptions | None = None
) -> bool:
    """Whether a request is grant-free MCP discovery. Pure.

    Only protocol setup and tool or skill schemas qualify: never data, effects,
    or batches. ``path`` is the decoded routing path.
    """
    options = options or DEFAULT_DISCOVERY
    if path not in options.paths:
        return False
    return call_is_discovery(method, path, body, parse_jsonrpc(body), options)


def _digest_error() -> ResourceError:
    return ResourceError(400, "body_digest_mismatch")


def check_body_digest(body: bytes, expected: str) -> None:
    """Raise ``ResourceError(400, "body_digest_mismatch")`` unless ``body``
    hashes to ``expected`` (unpadded base64url SHA-256)."""
    if BODY_SHA256.fullmatch(expected) is None:
        raise ValueError("expected is not a canonical unpadded base64url SHA-256")
    if body_digest(body) != expected:
        raise _digest_error()


class DigestVerifier:
    """Hash streamed bytes and compare them with the digest a request was
    authorized with (``RequestFacts.body_sha256``).

    Feed every chunk to ``update`` as it is consumed and call ``verify``
    before any effect; a mismatch raises ``body_digest_mismatch`` (400).
    """

    def __init__(self, expected: str, *, limit: int | None = None) -> None:
        if BODY_SHA256.fullmatch(expected) is None:
            raise ValueError("expected is not a canonical unpadded base64url SHA-256")
        self.expected = expected
        self.limit = limit
        self.size = 0
        self._hash = hashlib.sha256()

    def update(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.limit is not None and self.size > self.limit:
            raise ResourceError(413, "request_too_large")
        self._hash.update(chunk)

    def verify(self) -> None:
        digest = base64.urlsafe_b64encode(self._hash.digest()).decode("ascii").rstrip("=")
        if digest != self.expected:
            raise _digest_error()


async def verified_chunks(
    source: AsyncIterable[bytes], expected: str, *, limit: int | None = None
) -> AsyncIterator[bytes]:
    """Yield ``source`` while hashing it, holding the final chunk back until
    the digest of everything read matches ``expected``.

    On a mismatch the consumer never receives the last bytes and the iterator
    raises ``body_digest_mismatch`` (400) instead of ending; above ``limit``
    it raises ``request_too_large`` (413). Stage the bytes and commit only
    after a clean end.
    """
    verifier = DigestVerifier(expected, limit=limit)
    held: bytes | None = None
    async for chunk in source:
        if not chunk:
            continue
        verifier.update(chunk)
        if held is not None:
            yield held
        held = chunk
    verifier.verify()
    if held is not None:
        yield held
