"""Online authorization and authentication against the Nebartva authority."""

from __future__ import annotations

import ssl
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, TypeAlias
from urllib.parse import quote

import anyio
import httpx

from ._config import ResourceConfig
from ._errors import PolicyRule, PrincipalError, ResourceError
from ._facts import (
    DEFAULT_DISCOVERY,
    DiscoveryOptions,
    RequestFacts,
    call_is_discovery,
    observe,
    parse_jsonrpc,
)
from ._trust import trust_context
from ._types import (
    AGENT_ID,
    REASON,
    REQUEST_CHANNEL,
    Capability,
    JSONValue,
    Principal,
    Scope,
    dumps,
    is_service_identity_id,
    parse_principal,
    strict_loads,
)

AUTHORIZATION_VERSION = "nebartva.request-authorization.v1"
AUTHENTICATION_VERSION = "nebartva.request-authentication.v1"
MAXIMUM_ANSWER_BYTES = 64 * 1024
# The authority's 400 refusals of an opt-in the calling service may not have,
# each also the package's error category (500), except that a verified service
# identity asking for a session ID it cannot have is refused with
# SERVICE_IDENTITY_HTTP_ONLY, which maps to that category's 403.
SESSION_ID_NOT_PERMITTED = "session_id_not_permitted"
PRINCIPAL_ON_DENIAL_NOT_PERMITTED = "principal_on_denial_not_permitted"
SERVICE_IDENTITY_HTTP_ONLY = "service_identity_http_only"
DiscoveryMode = Literal["auto", "authenticate", "authorize"]
ResponseDetail = Literal["coverage"]


def _service_identity_http_only() -> ResourceError:
    """A service identity on an MCP path: MCP is for agents."""
    return ResourceError(403, "service_identity_http_only")


class _Invalid(Exception):
    """An authority answer that fails validation (mapped to 503)."""


# The authority's reason for an attestation that was already used.
REPLAY_DETECTED = "replay_detected"


class _Replayed(Exception):
    """A valid allow or authentication marked ``retry``: the attestation was
    already used (mapped to 401 ``replay_detected``)."""


class _Refused(Exception):
    """The authority refused a requested opt-in: mapped to 500, or to the 403
    of service_identity_http_only for a verified service identity."""

    def __init__(
        self,
        reason: Literal[
            "session_id_not_permitted",
            "principal_on_denial_not_permitted",
            "service_identity_http_only",
        ],
    ) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class DecisionPolicy:
    """Local refusals applied to an allow, each answering 403 ``grant_required``.

    ``require_session_scope`` refuses agent-grant coverage;
    ``max_remaining_ttl_seconds`` refuses standing grants and grants expiring
    later than that; ``refuse_standing`` refuses standing (null-expiry) grants.
    """

    require_session_scope: bool = False
    max_remaining_ttl_seconds: int | None = None
    refuse_standing: bool = False

    def __post_init__(self) -> None:
        if self.max_remaining_ttl_seconds is not None and (
            type(self.max_remaining_ttl_seconds) is not int or self.max_remaining_ttl_seconds < 1
        ):
            raise ValueError("max_remaining_ttl_seconds is at least 1 when set")


@dataclass(frozen=True, slots=True)
class Coverage:
    """The ``response_detail: coverage`` fields of an allow."""

    covered_by: Scope
    standing: bool
    overridden: bool


@dataclass(frozen=True, slots=True)
class Authorization:
    """A verified ``/v1/request-authorize`` allow."""

    principal: Principal
    grant_id: str
    scope: Scope
    expires_at: int | None
    capability: Capability
    request_channel: str | None = None
    coverage: Coverage | None = None
    kind: Literal["authorization"] = "authorization"

    @property
    def agent_id(self) -> str:
        return self.principal.agent_id


@dataclass(frozen=True, slots=True)
class Authentication:
    """A verified ``/v1/request-authenticate`` identity (grant-free discovery)."""

    principal: Principal
    expires_at: int
    kind: Literal["authentication"] = "authentication"

    @property
    def agent_id(self) -> str:
        return self.principal.agent_id


Verified: TypeAlias = Authorization | Authentication


@dataclass(frozen=True, slots=True)
class GrantStatus:
    """``GET /v1/grants/{grant_id}``; a null ``expires_at`` is standing."""

    grant_id: str
    active: bool
    expires_at: int | None
    revoked_at: int | None


def _integer(value: object) -> bool:
    return type(value) is int


def _optional_integer(value: object) -> bool:
    return value is None or type(value) is int


def _no_reason(answer: Mapping[str, Any]) -> bool:
    return answer.get("reason") in (None, "")


def _reason(answer: Mapping[str, Any]) -> str | None:
    """The authority's reason when it is a short code; anything else is dropped."""
    reason = answer.get("reason")
    return reason if isinstance(reason, str) and REASON.fullmatch(reason) else None


class Authorizer:
    """Asks the authority about one request at a time.

    Holds no per-request state, caches nothing, and never retries: each
    attestation is single-use. The transport follows no redirects, verifies
    TLS, and the configured timeout is a total deadline. ``transport`` and
    ``clock`` are injectable for tests. ``default_capability`` replaces
    ``<service_id>.access`` when a call names no capability; unlike a per-call
    capability it does not disable discovery.
    """

    def __init__(
        self,
        config: ResourceConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
        default_capability: Capability | None = None,
    ) -> None:
        if default_capability is not None and not isinstance(default_capability, Capability):
            raise ValueError("default_capability must be a Capability")
        self.config = config
        self.default_capability = default_capability or Capability.default(config.service_id)
        self._transport = transport
        self._clock = clock
        self._tls: ssl.SSLContext | None = None

    def __repr__(self) -> str:
        return f"Authorizer(service_id={self.config.service_id!r})"

    # Public API -----------------------------------------------------------

    async def verify(
        self,
        facts: RequestFacts,
        *,
        capability: Capability | None = None,
        policy: DecisionPolicy | None = None,
        discovery: DiscoveryMode = "auto",
        discovery_options: DiscoveryOptions | None = None,
        include_request_channel: bool = False,
        response_detail: ResponseDetail | None = None,
        include_session_id: bool = False,
        include_principal_on_denial: bool = False,
        attestation: str | None = None,
        reject_other_credentials: bool = False,
    ) -> Verified:
        """Observe, classify, ask the authority, validate, apply ``policy``.

        ``discovery="auto"`` authenticates grant-free MCP discovery and
        authorizes everything else; an explicit ``capability`` always
        authorizes. ``"authenticate"`` forces identity only and
        ``"authorize"`` forces a grant check. ``include_session_id`` asks
        for the raw session ID in the principal, which the service's
        registration must permit. ``include_principal_on_denial`` asks for
        the verified principal on a denial too (a permitted relay only); it
        is then ``ResourceError.principal``. ``attestation`` replaces the
        ``Nebartva-Request`` header; ``reject_other_credentials`` refuses an
        ``Authorization``, ``Cookie``, or ``Agent-Session`` header alongside
        the attestation. A request with a precomputed ``body_sha256`` is never
        discovery. Raises ``ResourceError``.
        """

        options = discovery_options or DEFAULT_DISCOVERY
        on_mcp = facts.routing_path in options.paths

        def identity() -> Awaitable[Authentication]:
            return self._authenticate(
                facts,
                include_session_id=include_session_id,
                attestation=attestation,
                reject_other_credentials=reject_other_credentials,
                on_mcp=on_mcp,
            )

        if discovery == "authenticate":
            return await identity()
        if discovery == "auto" and capability is None and facts.body_sha256 is None:
            call = parse_jsonrpc(facts.body) if facts.routing_path in options.paths else None
            if call_is_discovery(facts.method, facts.routing_path, facts.body, call, options):
                return await identity()
        elif discovery not in ("auto", "authorize"):
            raise ValueError("discovery must be auto, authenticate, or authorize")
        return await self._authorize(
            facts,
            capability=capability,
            policy=policy,
            include_request_channel=include_request_channel,
            response_detail=response_detail,
            include_session_id=include_session_id,
            include_principal_on_denial=include_principal_on_denial,
            attestation=attestation,
            reject_other_credentials=reject_other_credentials,
            on_mcp=on_mcp,
        )

    async def authorize(
        self,
        facts: RequestFacts,
        *,
        capability: Capability | None = None,
        policy: DecisionPolicy | None = None,
        include_request_channel: bool = False,
        response_detail: ResponseDetail | None = None,
        include_session_id: bool = False,
        include_principal_on_denial: bool = False,
        attestation: str | None = None,
        reject_other_credentials: bool = False,
    ) -> Authorization:
        """``/v1/request-authorize`` for ``capability`` (default
        ``<service_id>.access``), asked by session. Never discovery.

        ``include_session_id`` asks for the raw session ID in the principal;
        ``include_principal_on_denial`` returns the verified principal of a
        denial as ``ResourceError.principal``. An authority refusal of either
        is 500 ``session_id_not_permitted`` or
        ``principal_on_denial_not_permitted``. A service identity on a
        default MCP path is 403 ``service_identity_http_only``."""
        return await self._authorize(
            facts,
            capability=capability,
            policy=policy,
            include_request_channel=include_request_channel,
            response_detail=response_detail,
            include_session_id=include_session_id,
            include_principal_on_denial=include_principal_on_denial,
            attestation=attestation,
            reject_other_credentials=reject_other_credentials,
            on_mcp=facts.routing_path in DEFAULT_DISCOVERY.paths,
        )

    async def _authorize(
        self,
        facts: RequestFacts,
        *,
        capability: Capability | None,
        policy: DecisionPolicy | None,
        include_request_channel: bool,
        response_detail: ResponseDetail | None,
        include_session_id: bool,
        include_principal_on_denial: bool,
        attestation: str | None,
        reject_other_credentials: bool,
        on_mcp: bool,
    ) -> Authorization:
        if response_detail not in (None, "coverage"):
            raise ValueError("response_detail must be None or 'coverage'")
        if policy is not None and not isinstance(policy, DecisionPolicy):
            raise ValueError("policy must be a DecisionPolicy")
        attestation, observed = observe(
            facts, attestation=attestation, reject_other_credentials=reject_other_credentials
        )
        capability = capability or self.default_capability
        request: dict[str, JSONValue] = {
            "version": AUTHORIZATION_VERSION,
            "request_attestation": attestation,
            "observed_request": observed.wire(),
            "capability": capability.wire(),
            "operation": (
                {"operation_id": observed.idempotency_key} if observed.idempotency_key else {}
            ),
            "include_principal": True,
        }
        if include_request_channel:
            request["include_request_channel"] = True
        if response_detail is not None:
            request["response_detail"] = response_detail
        if include_session_id:
            request["include_session_id"] = True
        refusals = set()
        if include_session_id:
            refusals.add(SESSION_ID_NOT_PERMITTED)
            refusals.add(SERVICE_IDENTITY_HTTP_ONLY)
        if include_principal_on_denial:
            request["include_principal_on_denial"] = True
            refusals.add(PRINCIPAL_ON_DENIAL_NOT_PERMITTED)
        body = dumps(request)
        try:
            answer = await self._post(
                "/v1/request-authorize", body, AUTHORIZATION_VERSION, frozenset(refusals)
            )
            now = self._clock()
            result = _authorization(
                answer,
                now,
                capability,
                include_request_channel,
                response_detail is not None,
                include_session_id,
                include_principal_on_denial,
            )
        except _Replayed:
            raise ResourceError(401, "replay_detected") from None
        except _Refused as refused:
            if refused.reason == SERVICE_IDENTITY_HTTP_ONLY:
                raise _service_identity_http_only() from None
            raise ResourceError(500, refused.reason) from None
        except (_Invalid, PrincipalError, httpx.HTTPError, TimeoutError, ValueError):
            raise self._unavailable() from None
        if isinstance(result, _Denial):
            raise ResourceError(
                403,
                "grant_required",
                reason=_reason(answer),
                capability=capability,
                service_id=self.config.service_id,
                principal=result.principal,
            )
        if on_mcp and is_service_identity_id(result.principal.agent_id):
            # Refused before any decision policy: no policy makes MCP right.
            raise _service_identity_http_only()
        if policy is not None:
            self._apply(policy, result, now)
        return result

    async def authenticate(
        self,
        facts: RequestFacts,
        *,
        include_session_id: bool = False,
        attestation: str | None = None,
        reject_other_credentials: bool = False,
    ) -> Authentication:
        """``/v1/request-authenticate``: identity only, no grant.

        ``include_session_id`` asks for the raw session ID in the principal;
        an authority refusal is 500 ``session_id_not_permitted``. A service
        identity on a default MCP path is 403 ``service_identity_http_only``."""
        return await self._authenticate(
            facts,
            include_session_id=include_session_id,
            attestation=attestation,
            reject_other_credentials=reject_other_credentials,
            on_mcp=facts.routing_path in DEFAULT_DISCOVERY.paths,
        )

    async def _authenticate(
        self,
        facts: RequestFacts,
        *,
        include_session_id: bool,
        attestation: str | None,
        reject_other_credentials: bool,
        on_mcp: bool,
    ) -> Authentication:
        attestation, observed = observe(
            facts, attestation=attestation, reject_other_credentials=reject_other_credentials
        )
        request: dict[str, JSONValue] = {
            "version": AUTHENTICATION_VERSION,
            "request_attestation": attestation,
            "observed_request": observed.wire(),
            "include_principal": True,
        }
        if include_session_id:
            request["include_session_id"] = True
        body = dumps(request)
        refusals = (
            frozenset({SESSION_ID_NOT_PERMITTED, SERVICE_IDENTITY_HTTP_ONLY})
            if include_session_id
            else frozenset()
        )
        refused_reason: str | None = None
        try:
            answer = await self._post(
                "/v1/request-authenticate", body, AUTHENTICATION_VERSION, refusals
            )
            if (
                answer.get("version") != AUTHENTICATION_VERSION
                or type(answer.get("authenticated")) is not bool
                or type(answer.get("retry")) is not bool
            ):
                raise _Invalid
            if not answer["authenticated"]:
                if answer.get("reason") == REPLAY_DETECTED:
                    # The authority's answer to an attestation already used.
                    raise _Replayed
                authenticated = None
                refused_reason = _reason(answer)
            else:
                agent = answer.get("agent_id")
                principal = parse_principal(
                    answer.get("principal"), include_session_id=include_session_id
                )
                expires_at = answer.get("expires_at")
                if (
                    not isinstance(agent, str)
                    or AGENT_ID.fullmatch(agent) is None
                    or principal.agent_id != agent
                    or type(expires_at) is not int
                    or expires_at <= self._clock()
                    or not _no_reason(answer)
                ):
                    raise _Invalid
                if answer["retry"]:
                    raise _Replayed
                authenticated = Authentication(principal, expires_at)
        except _Replayed:
            raise ResourceError(401, "replay_detected") from None
        except _Refused as refused:
            if refused.reason == SERVICE_IDENTITY_HTTP_ONLY:
                raise _service_identity_http_only() from None
            raise ResourceError(500, refused.reason) from None
        except (_Invalid, PrincipalError, httpx.HTTPError, TimeoutError, ValueError):
            raise self._unavailable() from None
        if authenticated is None:
            raise ResourceError(401, "identity_invalid", reason=refused_reason)
        if on_mcp and is_service_identity_id(authenticated.principal.agent_id):
            raise _service_identity_http_only()
        return authenticated

    async def grant_status(self, grant_id: str) -> GrantStatus:
        """``GET /v1/grants/{grant_id}`` for a grant this service owns.

        404 is ``grant_not_found``; anything else unexpected is
        ``authority_unavailable`` (503).
        """
        if not isinstance(grant_id, str) or not grant_id:
            raise ValueError("grant_id must be a non-empty string")
        path = "/v1/grants/" + quote(grant_id, safe="")
        try:
            answer = await self._request("GET", path, None, allow_not_found=True)
            if answer is None:
                raise ResourceError(404, "grant_not_found")
            expires_at, revoked_at = answer.get("expires_at"), answer.get("revoked_at")
            if (
                answer.get("grant_id") != grant_id
                or type(answer.get("active")) is not bool
                or not _optional_integer(expires_at)
                or not _optional_integer(revoked_at)
            ):
                raise _Invalid
        except (_Invalid, httpx.HTTPError, TimeoutError, ValueError):
            raise self._unavailable() from None
        return GrantStatus(grant_id, answer["active"], expires_at, revoked_at)

    # Internals ------------------------------------------------------------

    def _unavailable(self) -> ResourceError:
        return ResourceError(503, "authority_unavailable")

    def _apply(self, policy: DecisionPolicy, result: Authorization, now: float) -> None:
        def refuse(rule: PolicyRule) -> ResourceError:
            return ResourceError(
                403,
                "grant_required",
                capability=result.capability,
                service_id=self.config.service_id,
                reason=rule,
                refused_by=rule,
            )

        if policy.require_session_scope and result.scope != "session":
            raise refuse("session_scope_required")
        if policy.refuse_standing and result.expires_at is None:
            raise refuse("standing_refused")
        if policy.max_remaining_ttl_seconds is not None and (
            result.expires_at is None or result.expires_at - now > policy.max_remaining_ttl_seconds
        ):
            raise refuse("remaining_ttl_exceeded")

    def _client(self) -> httpx.AsyncClient:
        if self._transport is not None:
            return httpx.AsyncClient(transport=self._transport, follow_redirects=False)
        if self._tls is None:
            # The pinned roots, never the platform store; ca_file adds to them.
            self._tls = trust_context(self.config.ca_pem)
        return httpx.AsyncClient(verify=self._tls, follow_redirects=False)

    async def _post(
        self, path: str, body: bytes, version: str, refusals: frozenset[str]
    ) -> dict[str, Any]:
        answer = await self._request(
            "POST", path, body, refusal_version=version if refusals else None, refusals=refusals
        )
        assert answer is not None
        return answer

    async def _request(
        self,
        method: str,
        path: str,
        body: bytes | None,
        *,
        allow_not_found: bool = False,
        refusal_version: str | None = None,
        refusals: frozenset[str] = frozenset(),
    ) -> dict[str, Any] | None:
        """One authority call. With ``refusal_version``, a 400 answer that is
        that endpoint's refusal of a requested opt-in (a reason in
        ``refusals``) raises ``_Refused``; every other non-200 answer is
        ``_Invalid``."""
        headers = {
            "Authorization": "Bearer " + self.config.service_token.get_secret_value(),
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        with anyio.fail_after(self.config.timeout_seconds):
            async with (
                self._client() as client,
                client.stream(
                    method, self.config.endpoint(path), headers=headers, content=body
                ) as response,
            ):
                if allow_not_found and response.status_code == 404:
                    return None
                refusal = refusal_version is not None and response.status_code == 400
                if response.status_code != 200 and not refusal:
                    raise _Invalid
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > MAXIMUM_ANSWER_BYTES:
                        raise _Invalid
        answer = strict_loads(bytes(data))
        if not isinstance(answer, dict):
            raise _Invalid
        if refusal:
            reason = answer.get("reason")
            if (
                answer.get("version") == refusal_version
                and reason in refusals
                and answer.get("allowed", answer.get("authenticated")) is False
                and "principal" not in answer
            ):
                raise _Refused(reason)
            raise _Invalid
        return answer


@dataclass(frozen=True, slots=True)
class _Denial:
    """A denial, with its verified principal on the permitted opt-in."""

    principal: Principal | None


def _authorization(
    answer: dict[str, Any],
    now: float,
    capability: Capability,
    include_request_channel: bool,
    coverage_requested: bool,
    include_session_id: bool,
    include_principal_on_denial: bool = False,
) -> Authorization | _Denial:
    """Validate a ``/v1/request-authorize`` answer; ``_Denial`` is a denial."""
    expires_at = answer.get("expires_at")
    if (
        answer.get("version") != AUTHORIZATION_VERSION
        or type(answer.get("allowed")) is not bool
        or type(answer.get("retry")) is not bool
        or "expires_at" not in answer
        or not _optional_integer(expires_at)
    ):
        raise _Invalid
    if not answer["allowed"]:
        if "principal" not in answer:
            return _Denial(None)
        if not include_principal_on_denial:
            raise _Invalid
        return _Denial(parse_principal(answer["principal"], include_session_id=include_session_id))
    grant_id, scope = answer.get("grant_id"), answer.get("scope")
    if (
        not isinstance(grant_id, str)
        or not grant_id
        or scope not in ("session", "agent")
        or not _no_reason(answer)
        or (expires_at is not None and expires_at <= now)
    ):
        raise _Invalid
    principal = parse_principal(answer.get("principal"), include_session_id=include_session_id)
    channel = None
    # An explicit null is the same as an absent member, as the authority's
    # own strict decoder reads it.
    if include_request_channel and answer.get("request_channel") is not None:
        channel = answer["request_channel"]
        if not isinstance(channel, str) or REQUEST_CHANNEL.fullmatch(channel) is None:
            raise _Invalid
    coverage = None
    detail = ("covered_by", "standing", "overridden")
    present = [answer.get(name) is not None for name in detail]
    # All three members or none; a null member counts as absent.
    if coverage_requested and any(present):
        covered_by, standing, overridden = (answer.get(name) for name in detail)
        if (
            not all(present)
            or covered_by not in ("session", "agent")
            or type(standing) is not bool
            or type(overridden) is not bool
        ):
            raise _Invalid
        coverage = Coverage(covered_by, standing, overridden)
    if answer["retry"]:
        # An exact replay of an attestation already used: the authority
        # repeats its recorded allow. Refuse it; a fresh attestation is needed.
        raise _Replayed
    return Authorization(
        principal=principal,
        grant_id=grant_id,
        scope=scope,
        expires_at=expires_at,
        capability=capability,
        request_channel=channel,
        coverage=coverage,
    )
