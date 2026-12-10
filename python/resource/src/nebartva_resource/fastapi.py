"""FastAPI dependency returning ``Verified`` for routes that choose their own
capability. Requires FastAPI (already a dependency of FastAPI services; it is
not a dependency of this package).

Use either the middleware or this dependency for a request, never both: an
attestation is single-use.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Any, TypeAlias

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from ._authorizer import Authorizer, DecisionPolicy, DiscoveryMode, ResponseDetail, Verified
from ._errors import ResourceError
from ._facts import DiscoveryOptions, JsonRpcCall, RequestFacts, parse_jsonrpc
from ._types import Capability
from .asgi import DEFAULT_BODY_LIMIT, MAXIMUM_BODY_LIMIT, STATE_KEY

CapabilitySource: TypeAlias = (
    Capability
    | Callable[
        [RequestFacts, JsonRpcCall | None], "Capability | Awaitable[Capability | None] | None"
    ]
    | None
)


class NebartvaHTTPException(HTTPException):
    """An ``HTTPException`` carrying the ``ResourceError``.

    Without a handler FastAPI renders ``{"detail": <default body>}``; register
    ``resource_error_handler`` to render the default body itself.
    """

    def __init__(self, error: ResourceError) -> None:
        super().__init__(status_code=error.status or 500, detail=error.body())
        self.error = error


async def resource_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """``app.add_exception_handler(NebartvaHTTPException, resource_error_handler)``."""
    error = exc.error if isinstance(exc, NebartvaHTTPException) else exc
    if not isinstance(error, ResourceError):
        raise exc
    return JSONResponse(
        error.body(), status_code=error.status or 500, headers={"cache-control": "no-store"}
    )


async def _read_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise ResourceError(413, "request_too_large")
    chunks: list[bytes] = []
    size = 0
    try:
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise ResourceError(413, "request_too_large")
            chunks.append(chunk)
    except ResourceError:
        raise
    except Exception:
        raise ResourceError(400, "request_incomplete") from None
    body = b"".join(chunks)
    # Starlette caches the body here; FastAPI then parses the same bytes.
    request._body = body
    return body


def nebartva_dependency(
    authorizer: Authorizer,
    *,
    capability: CapabilitySource = None,
    policy: DecisionPolicy | None = None,
    discovery: DiscoveryMode = "auto",
    discovery_options: DiscoveryOptions | None = None,
    include_request_channel: bool = False,
    response_detail: ResponseDetail | None = None,
    include_session_id: bool = False,
    include_principal_on_denial: bool = False,
    body_limit: int = DEFAULT_BODY_LIMIT,
) -> Callable[[Request], Awaitable[Verified]]:
    """A dependency that verifies the request and returns ``Verified``.

    ``capability`` is fixed or derived from the facts and the parsed JSON-RPC
    call. The result is also stored as ``request.state.nebartva``. Refusals
    raise ``NebartvaHTTPException``.
    """
    if not 0 <= body_limit <= MAXIMUM_BODY_LIMIT:
        raise ValueError("body_limit is at most 16 MiB")

    async def dependency(request: Request) -> Verified:
        state: Any = request.scope.get("state")
        if isinstance(state, dict) and state.get(STATE_KEY) is not None:
            raise RuntimeError("this request was already verified; an attestation is single-use")
        try:
            body = await _read_body(request, body_limit)
            facts = RequestFacts.from_asgi(request.scope, body)
            selected = capability
            if callable(selected):
                value = selected(facts, parse_jsonrpc(body))
                selected = await value if inspect.isawaitable(value) else value
            result = await authorizer.verify(
                facts,
                capability=selected,
                policy=policy,
                discovery=discovery,
                discovery_options=discovery_options,
                include_request_channel=include_request_channel,
                response_detail=response_detail,
                include_session_id=include_session_id,
                include_principal_on_denial=include_principal_on_denial,
            )
        except ResourceError as error:
            raise NebartvaHTTPException(error) from None
        setattr(request.state, STATE_KEY, result)
        return result

    return dependency
