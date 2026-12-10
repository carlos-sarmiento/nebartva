"""ASGI adapter: authorization middleware and the grant-callback app.

Works with any ASGI stack (Starlette, FastAPI, FastMCP). The middleware
buffers the body up to a limit, replays it to the application, and exposes the
``Verified`` result as ``scope["state"]["nebartva"]`` (``request.state.nebartva``
in Starlette and FastAPI).
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Collection, Mapping, MutableMapping
from dataclasses import dataclass
from typing import Any, TypeAlias

from ._authorizer import (
    Authorizer,
    DecisionPolicy,
    DiscoveryMode,
    ResponseDetail,
    Verified,
)
from ._callbacks import (
    BodyReader,
    BodyTooLarge,
    Response,
    RevocationHook,
    ValidationPolicy,
    handle_revocation,
    handle_validation,
)
from ._config import ResourceConfig
from ._errors import ResourceError
from ._facts import (
    ATTESTATION_HEADER,
    DiscoveryOptions,
    JsonRpcCall,
    RequestFacts,
    parse_jsonrpc,
    single_header,
)
from ._types import Capability, dumps

Scope: TypeAlias = MutableMapping[str, Any]
Message: TypeAlias = MutableMapping[str, Any]
Receive: TypeAlias = Callable[[], Awaitable[Message]]
Send: TypeAlias = Callable[[Message], Awaitable[None]]
ASGIApp: TypeAlias = Callable[[Scope, Receive, Send], Awaitable[None]]

DEFAULT_BODY_LIMIT = 2 * 1024 * 1024
MAXIMUM_BODY_LIMIT = 16 * 1024 * 1024
VALIDATE_PATH = "/.well-known/nebartva/validate"
REVOCATIONS_PATH = "/.well-known/nebartva/revocations"
CALLBACK_PATHS = frozenset({VALIDATE_PATH, REVOCATIONS_PATH})
STATE_KEY = "nebartva"


@dataclass(frozen=True, slots=True)
class Route:
    """How the middleware treats one request, chosen by a resolver.

    ``public`` skips Nebartva entirely (the service owns that request's
    authentication, for example a health probe or a trusted-proxy route).
    """

    capability: Capability | None = None
    policy: DecisionPolicy | None = None
    discovery: DiscoveryMode = "auto"
    include_request_channel: bool = False
    response_detail: ResponseDetail | None = None
    include_session_id: bool = False
    include_principal_on_denial: bool = False
    public: bool = False


# Receives the facts and the strictly parsed JSON-RPC call (``None`` when the
# body is not exactly one JSON-RPC object), so per-tool capabilities need no
# second parse. May be async. Raise ``ResourceError`` to refuse the request.
Resolver: TypeAlias = Callable[
    [RequestFacts, JsonRpcCall | None], "Route | Awaitable[Route | None] | None"
]
# Renders a refusal. ``facts`` and ``call`` are ``None`` when the refusal
# happened before they were available.
DenialRenderer: TypeAlias = Callable[
    [ResourceError, RequestFacts | None, JsonRpcCall | None], Response
]


def json_renderer(
    error: ResourceError, facts: RequestFacts | None, call: JsonRpcCall | None
) -> Response:
    """The default: the error status with ``{"error": <category>, ...}``."""
    return Response.json(error.status or 500, error.body())


def jsonrpc_renderer(*, http_status: int | None = None, code: int = -32001) -> DenialRenderer:
    """Render refusals of JSON-RPC calls that carry an ``id`` as JSON-RPC
    errors (``error.data`` holds the default body). ``http_status`` overrides
    the HTTP status (for example 200 for clients that drop non-2xx bodies);
    other refusals use ``json_renderer``."""

    def render(
        error: ResourceError, facts: RequestFacts | None, call: JsonRpcCall | None
    ) -> Response:
        if call is None or not call.has_id:
            return json_renderer(error, facts, call)
        body = {
            "jsonrpc": "2.0",
            "id": call.id,
            "error": {"code": code, "message": error.category, "data": error.body()},
        }
        return Response.json(http_status or error.status or 500, body)

    return render


def verified(scope: Mapping[str, Any]) -> Verified | None:
    """The ``Verified`` result the middleware stored for this request."""
    state = scope.get("state")
    value = state.get(STATE_KEY) if isinstance(state, Mapping) else None
    return value if value is not None else None


async def send_response(send: Send, response: Response) -> None:
    headers = [
        (name.encode("latin-1"), value.encode("latin-1")) for name, value in response.headers
    ]
    if response.body or response.status not in (204, 304):
        headers.append((b"content-length", str(len(response.body)).encode()))
    if not any(name.lower() == "cache-control" for name, _ in response.headers):
        headers.append((b"cache-control", b"no-store"))
    await send({"type": "http.response.start", "status": response.status, "headers": headers})
    await send({"type": "http.response.body", "body": response.body, "more_body": False})


def _declared_length(scope: Mapping[str, Any]) -> int | None:
    for name, value in scope.get("headers", ()):
        if bytes(name).lower() == b"content-length":
            try:
                return int(bytes(value))
            except ValueError:
                return None
    return None


def asgi_body_reader(scope: Mapping[str, Any], receive: Receive) -> BodyReader:
    """A ``BodyReader`` over ASGI ``http.request`` messages."""

    async def read(limit: int) -> bytes:
        declared = _declared_length(scope)
        if declared is not None and declared > limit:
            raise BodyTooLarge
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                raise ResourceError(400, "request_incomplete")
            chunk = bytes(message.get("body", b""))
            size += len(chunk)
            if size > limit:
                raise BodyTooLarge
            chunks.append(chunk)
            if not message.get("more_body", False):
                return b"".join(chunks)

    return read


def _replay(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


class NebartvaMiddleware:
    """Authorize every protected HTTP request online before the application.

    - ``resolver`` chooses the capability, decision policy, and discovery mode
      per request (default: ``<service_id>.access`` with MCP discovery).
    - ``public_paths`` (exact decoded paths) and ``protect`` (a predicate on
      the ASGI scope) exempt requests; the two callback paths are always
      exempt, and served by ``callbacks`` when given.
    - ``body_limit`` (default 2 MiB, at most 16 MiB) answers 413 above it.
    - ``reject_other_credentials`` refuses an ``Authorization``, ``Cookie``,
      or ``Agent-Session`` header alongside the attestation (401
      ``headers_invalid``).
    - ``renderer`` renders refusals (``json_renderer`` or ``jsonrpc_renderer``).

    WebSocket connections on protected paths are closed: an attestation binds
    one HTTP request.
    """

    def __init__(
        self,
        app: ASGIApp,
        authorizer: Authorizer,
        *,
        resolver: Resolver | None = None,
        discovery_options: DiscoveryOptions | None = None,
        public_paths: Collection[str] = (),
        protect: Callable[[Scope], bool] | None = None,
        body_limit: int = DEFAULT_BODY_LIMIT,
        renderer: DenialRenderer = json_renderer,
        reject_other_credentials: bool = False,
        callbacks: ASGIApp | None = None,
    ) -> None:
        if not 0 <= body_limit <= MAXIMUM_BODY_LIMIT:
            raise ValueError("body_limit is at most 16 MiB")
        self.app = app
        self.authorizer = authorizer
        self.resolver = resolver
        self.discovery_options = discovery_options
        self.public_paths = frozenset(public_paths) | CALLBACK_PATHS
        self.protect = protect
        self.body_limit = body_limit
        self.renderer = renderer
        self.reject_other_credentials = reject_other_credentials
        self.callbacks = callbacks

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        kind = scope.get("type")
        if kind not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if self.callbacks is not None and kind == "http" and path in CALLBACK_PATHS:
            await self.callbacks(scope, receive, send)
            return
        if path in self.public_paths or (self.protect is not None and not self.protect(scope)):
            await self.app(scope, receive, send)
            return
        if kind == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        facts: RequestFacts | None = None
        call: JsonRpcCall | None = None
        try:
            # Refuse a missing or malformed attestation before reading the body.
            if single_header(RequestFacts.from_asgi(scope), ATTESTATION_HEADER) is None:
                raise ResourceError(401, "attestation_required")
            try:
                body = await asgi_body_reader(scope, receive)(self.body_limit)
            except BodyTooLarge:
                raise ResourceError(413, "request_too_large") from None
            facts = RequestFacts.from_asgi(scope, body)
            call = parse_jsonrpc(body)
            route = Route()
            if self.resolver is not None:
                route = await _maybe_await(self.resolver(facts, call)) or Route()
            if route.public:
                await self.app(scope, _replay(body, receive), send)
                return
            result = await self.authorizer.verify(
                facts,
                capability=route.capability,
                policy=route.policy,
                discovery=route.discovery,
                discovery_options=self.discovery_options,
                include_request_channel=route.include_request_channel,
                response_detail=route.response_detail,
                include_session_id=route.include_session_id,
                include_principal_on_denial=route.include_principal_on_denial,
                reject_other_credentials=self.reject_other_credentials,
            )
        except ResourceError as error:
            await send_response(send, self.renderer(error, facts, call))
            return
        except Exception:
            # A usage error (for example an invalid route) never reaches the
            # application; it is rendered like every package does.
            await send_response(
                send, self.renderer(ResourceError(500, "internal_error"), facts, call)
            )
            return
        state = scope.get("state")
        if not isinstance(state, MutableMapping):
            state = scope["state"] = {}
        state[STATE_KEY] = result
        await self.app(scope, _replay(body, receive), send)


def validation_app(config: ResourceConfig, policy: ValidationPolicy) -> ASGIApp:
    """An ASGI app answering validation callbacks (mount it at
    ``/.well-known/nebartva/validate``)."""

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        response = await handle_validation(
            config, policy, scope["method"], _headers(scope), asgi_body_reader(scope, receive)
        )
        await send_response(send, response)

    return app


def revocation_app(config: ResourceConfig, on_revocation: RevocationHook | None = None) -> ASGIApp:
    """An ASGI app acknowledging revocation pushes (mount it at
    ``/.well-known/nebartva/revocations``)."""

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        response = await handle_revocation(
            config,
            on_revocation,
            scope["method"],
            _headers(scope),
            asgi_body_reader(scope, receive),
        )
        await send_response(send, response)

    return app


def callback_app(
    config: ResourceConfig,
    validation_policy: ValidationPolicy,
    on_revocation: RevocationHook | None = None,
) -> ASGIApp:
    """One ASGI app for both callbacks, routed by the last path segment
    (``.../validate`` and ``.../revocations``); anything else is 404."""
    validate = validation_app(config, validation_policy)
    revoke = revocation_app(config, on_revocation)

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            raise RuntimeError("the callback app serves HTTP only")
        path = str(scope.get("path", ""))
        if path.endswith("/validate"):
            await validate(scope, receive, send)
        elif path.endswith("/revocations"):
            await revoke(scope, receive, send)
        else:
            await send_response(
                send,
                Response(
                    404, dumps({"error": "not_found"}), (("content-type", "application/json"),)
                ),
            )

    return app


def _headers(scope: Mapping[str, Any]) -> list[tuple[str, str]]:
    return [
        (bytes(name).decode("latin-1"), bytes(value).decode("latin-1"))
        for name, value in scope.get("headers", ())
    ]
