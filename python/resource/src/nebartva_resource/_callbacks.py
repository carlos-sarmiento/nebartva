"""Grant callbacks: credential check, validation answers, and revocations.

Framework-neutral: each handler takes the method, the header pairs, and a
body reader, and returns a ``Response``. ``nebartva_resource.asgi``
adapts them to ASGI.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import re
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, TypeAlias

from ._config import ResourceConfig
from ._errors import ResourceError, ValidationResponseError
from ._types import AGENT_ID, SERVICE_ID, JSONValue, Scope, dumps, strict_loads

VALIDATION_BODY_LIMIT = 64 * 1024
REVOCATION_BODY_LIMIT = 16 * 1024
MAXIMUM_APPROVAL_OPTIONS = 8
MAXIMUM_FINITE_TTL_SECONDS = 365 * 24 * 60 * 60
VALIDATION_MEMBERS = frozenset({"agent_id", "session_fingerprint", "type", "payload", "requested"})
RejectionCode = Literal[
    "request_invalid",
    "scope_unsupported",
    "standing_unsupported",
    "capability_invalid",
    "ttl_out_of_range",
]
REJECTION_CODES: frozenset[str] = frozenset(RejectionCode.__args__)  # type: ignore[attr-defined]
_RFC3339 = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d{1,9})?([Zz]|[+-]\d{2}:\d{2})", re.ASCII
)


class BodyTooLarge(Exception):
    """Raised by a ``BodyReader`` when the body exceeds the limit it was given."""


# Reads the whole body, raising ``BodyTooLarge`` above ``limit`` bytes (and
# ``ResourceError(400, "request_incomplete")`` when the client disconnects).
BodyReader: TypeAlias = Callable[[int], Awaitable[bytes]]
Headers: TypeAlias = Sequence[tuple[str, str]]


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    body: bytes = b""
    headers: Sequence[tuple[str, str]] = ()

    @classmethod
    def json(
        cls, status: int, value: JSONValue, headers: Sequence[tuple[str, str]] = ()
    ) -> Response:
        return cls(
            status,
            dumps(value),
            (("content-type", "application/json"), ("cache-control", "no-store"), *headers),
        )


def check_callback(config: ResourceConfig, headers: Headers) -> None:
    """Require ``Authorization: Bearer <validation_token>``.

    Compared in constant time over SHA-256 digests. A missing, repeated,
    empty, padded, or wrong header (including the service token) raises
    ``ResourceError(401, "callback_unauthorized")``.
    """
    values = [value for name, value in headers if name.lower() == "authorization"]
    supplied = values[0] if len(values) == 1 else ""
    expected = "Bearer " + config.validation_token.get_secret_value()
    matches = hmac.compare_digest(
        hashlib.sha256(supplied.encode("utf-8", "replace")).digest(),
        hashlib.sha256(expected.encode()).digest(),
    )
    if len(values) != 1 or not matches:
        raise ResourceError(401, "callback_unauthorized")


# Validation ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RequestedOption:
    """The grant option the requester asked for: standing (agent scope, no
    TTL) or finite (``ttl_seconds`` from 1 to 31536000)."""

    scope: Scope
    standing: bool
    ttl_seconds: int | None = None

    def wire(self) -> dict[str, JSONValue]:
        value: dict[str, JSONValue] = {"scope": self.scope, "standing": self.standing}
        if self.ttl_seconds is not None:
            value["ttl_seconds"] = self.ttl_seconds
        return value

    def key(self) -> tuple[str, bool, int | None]:
        return (self.scope, self.standing, self.ttl_seconds)


@dataclass(frozen=True, slots=True)
class ApprovalOption:
    """An alternative the operator may approve instead of the requested option."""

    label: str
    scope: Scope
    standing: bool
    ttl_seconds: int | None = None

    def wire(self) -> dict[str, JSONValue]:
        value: dict[str, JSONValue] = {
            "label": self.label,
            "scope": self.scope,
            "standing": self.standing,
        }
        if self.ttl_seconds is not None:
            value["ttl_seconds"] = self.ttl_seconds
        return value

    def key(self) -> tuple[str, bool, int | None]:
        return (self.scope, self.standing, self.ttl_seconds)


@dataclass(frozen=True, slots=True)
class ValidationRequest:
    """A strictly decoded validation callback body."""

    agent_id: str
    session_fingerprint: str
    type: str
    payload: JSONValue
    requested: RequestedOption


@dataclass(frozen=True, slots=True)
class Display:
    title: str
    summary: str


@dataclass(frozen=True, slots=True)
class Accept:
    """Accept the request as ``canonical_type``/``canonical_payload``.

    ``additional_data`` is omitted from the answer when left unset or None.
    """

    canonical_type: str
    canonical_payload: JSONValue
    display: Display
    approval_options: Sequence[ApprovalOption] = ()
    additional_data: JSONValue = None


@dataclass(frozen=True, slots=True)
class Reject:
    """Reject the request, with an optional rejection code.

    Only ``ttl_out_of_range`` carries ``max_ttl_seconds``, and it requires it.
    """

    code: RejectionCode | None = None
    max_ttl_seconds: int | None = None


ValidationResult: TypeAlias = Accept | Reject
ValidationPolicy: TypeAlias = Callable[
    [ValidationRequest], ValidationResult | Awaitable[ValidationResult]
]


def _requested_option(value: object) -> RequestedOption | None:
    if not isinstance(value, dict) or not {"scope", "standing"} <= set(value) <= {
        "scope",
        "standing",
        "ttl_seconds",
    }:
        return None
    scope, standing, ttl = value["scope"], value["standing"], value.get("ttl_seconds")
    if scope not in ("session", "agent") or type(standing) is not bool:
        return None
    if standing:
        if "ttl_seconds" in value or scope != "agent":
            return None
    elif type(ttl) is not int or not 1 <= ttl <= MAXIMUM_FINITE_TTL_SECONDS:
        return None
    return RequestedOption(scope, standing, ttl)


def decode_validation_request(value: object) -> ValidationRequest | None:
    """Strictly decode a callback body: exactly the five members, a valid
    agent, a non-empty fingerprint and type, and a valid requested option."""
    if not isinstance(value, dict) or set(value) != VALIDATION_MEMBERS:
        return None
    agent, fingerprint, kind = value["agent_id"], value["session_fingerprint"], value["type"]
    requested = _requested_option(value["requested"])
    if (
        not isinstance(agent, str)
        or AGENT_ID.fullmatch(agent) is None
        or not isinstance(fingerprint, str)
        or not fingerprint
        or not isinstance(kind, str)
        or not kind
        or requested is None
    ):
        return None
    return ValidationRequest(agent, fingerprint, kind, value["payload"], requested)


def _byte_length(value: object, minimum: int, maximum: int) -> bool:
    return isinstance(value, str) and minimum <= len(value.encode("utf-8")) <= maximum


def _option_valid(scope: object, standing: object, ttl: int | None) -> bool:
    if scope not in ("session", "agent") or type(standing) is not bool:
        return False
    if standing:
        return scope == "agent" and ttl is None
    return type(ttl) is int and 1 <= ttl <= MAXIMUM_FINITE_TTL_SECONDS


def build_validation_answer(
    requested: RequestedOption, result: ValidationResult
) -> dict[str, JSONValue]:
    """Turn a policy result into the wire answer.

    Raises ``ValidationResponseError`` (500) for anything the authority would
    reject, so a policy bug fails at the service instead of at approval time.
    """
    if isinstance(result, Reject):
        if result.code is None:
            if result.max_ttl_seconds is not None:
                raise ValidationResponseError("max_ttl_seconds needs ttl_out_of_range")
            return {"valid": False}
        if result.code not in REJECTION_CODES:
            raise ValidationResponseError("unknown rejection code")
        answer: dict[str, JSONValue] = {"valid": False, "rejection_code": result.code}
        if result.code == "ttl_out_of_range":
            ttl = result.max_ttl_seconds
            if type(ttl) is not int or not 1 <= ttl <= MAXIMUM_FINITE_TTL_SECONDS:
                raise ValidationResponseError("ttl_out_of_range needs max_ttl_seconds")
            answer["max_ttl_seconds"] = ttl
        elif result.max_ttl_seconds is not None:
            raise ValidationResponseError("only ttl_out_of_range carries max_ttl_seconds")
        return answer
    if not isinstance(result, Accept):
        raise ValidationResponseError("a policy returns Accept or Reject")
    if not _byte_length(result.canonical_type, 1, 128):
        raise ValidationResponseError("canonical_type is 1 to 128 bytes")
    if not isinstance(result.display, Display):
        raise ValidationResponseError("display is a Display")
    if not _byte_length(result.display.title, 1, 160):
        raise ValidationResponseError("display.title is 1 to 160 bytes")
    if not _byte_length(result.display.summary, 1, 1000):
        raise ValidationResponseError("display.summary is 1 to 1000 bytes")
    options = list(result.approval_options)
    if len(options) > MAXIMUM_APPROVAL_OPTIONS:
        raise ValidationResponseError("at most 8 approval options")
    seen = {requested.key()}
    for option in options:
        if (
            not isinstance(option, ApprovalOption)
            or not _byte_length(option.label, 1, 80)
            or not _option_valid(option.scope, option.standing, option.ttl_seconds)
        ):
            raise ValidationResponseError("invalid approval option")
        if option.key() in seen:
            raise ValidationResponseError(
                "approval options must differ from each other and the request"
            )
        seen.add(option.key())
    answer = {
        "valid": True,
        "canonical_type": result.canonical_type,
        "canonical_payload": result.canonical_payload,
        "requested_option": requested.wire(),
        "approval_options": [option.wire() for option in options],
        "display": {"title": result.display.title, "summary": result.display.summary},
    }
    if result.additional_data is not None:
        answer["additional_data"] = result.additional_data
    try:
        dumps(answer)
    except (TypeError, ValueError):
        raise ValidationResponseError("canonical_payload and additional_data are JSON") from None
    return answer


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


async def handle_validation(
    config: ResourceConfig,
    policy: ValidationPolicy,
    method: str,
    headers: Headers,
    read_body: BodyReader,
) -> Response:
    """``POST /.well-known/nebartva/validate``.

    Order: method ``POST`` (else 405), callback credential (401), body at most
    64 KiB (413), strict decode (a malformed body is rejected with
    ``request_invalid``), policy, then the answer builder (500 for an answer
    the authority would reject). A policy that raises anything but a
    ``ResourceError`` answers 503 ``validation_unavailable``.
    """
    if method != "POST":
        return Response.json(405, {"error": "method_not_allowed"}, (("allow", "POST"),))
    try:
        check_callback(config, headers)
        body = await read_body(VALIDATION_BODY_LIMIT)
    except BodyTooLarge:
        return Response.json(413, {"error": "request_too_large"})
    except ResourceError as error:
        return Response.json(error.status or 400, error.body())
    try:
        request = decode_validation_request(strict_loads(body))
    except ValueError:
        request = None
    if request is None:
        return Response.json(200, {"valid": False, "rejection_code": "request_invalid"})
    try:
        try:
            result = await _maybe_await(policy(request))
        except ResourceError:
            raise
        except Exception:
            # Live state the policy needs is unavailable; the authority retries.
            raise ResourceError(503, "validation_unavailable") from None
        answer = build_validation_answer(request.requested, result)
    except ResourceError as error:
        return Response.json(error.status or 500, error.body())
    return Response.json(200, answer)


def validation_handler(
    config: ResourceConfig, policy: ValidationPolicy
) -> Callable[[str, Headers, BodyReader], Awaitable[Response]]:
    """Bind ``handle_validation`` to a configuration and policy."""

    async def handler(method: str, headers: Headers, read_body: BodyReader) -> Response:
        return await handle_validation(config, policy, method, headers, read_body)

    return handler


# Built-in policies --------------------------------------------------------


def _same_json(left: JSONValue, right: JSONValue) -> bool:
    """JSON equality that keeps ``true`` distinct from ``1``."""
    try:
        return dumps(_sorted(left)) == dumps(_sorted(right))
    except (TypeError, ValueError):
        return False


def _sorted(value: JSONValue) -> JSONValue:
    if isinstance(value, Mapping):
        return {key: _sorted(value[key]) for key in sorted(value)}
    if isinstance(value, list | tuple):
        return [_sorted(item) for item in value]
    return value


# Static text, or text derived from the canonical payload (and, for a
# two-parameter callable, the validation request).
Derived: TypeAlias = str | Callable[..., str]
# The exact payload, or a canonicalizer of the payload (and, for a
# two-parameter callable, the validation request) returning the canonical
# payload, a ``Reject``, or ``None`` (``capability_invalid``); it may be async.
Canonicalizer: TypeAlias = Callable[..., Any]


def _arity(function: Callable[..., Any], name: str) -> int:
    """1 or 2: whether a callable takes the payload, or the payload and the
    request. Anything else is a construction error."""
    try:
        parameters = inspect.signature(function).parameters.values()
    except (TypeError, ValueError):
        return 1
    positional = [p for p in parameters if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    required = [p for p in positional if p.default is p.empty]
    if any(p.kind == p.VAR_POSITIONAL for p in parameters) or len(positional) >= 2:
        return 2
    if len(required) <= 1 and positional:
        return 1
    raise ValueError(f"{name} takes the payload, or the payload and the request")


def _call(function: Callable[..., Any], arity: int, payload: JSONValue, request: Any) -> Any:
    return function(payload, request) if arity == 2 else function(payload)


@dataclass(frozen=True, slots=True)
class GrantPolicy:
    """One capability type's validation rules for ``grant_table_policy``.

    ``payload`` is the exact payload to accept, or a canonicalizer (see
    ``Canonicalizer``); a canonicalizer that raises is a policy failure (503
    ``validation_unavailable``). ``title``, ``summary``, and
    ``additional_data`` are static or derived from the canonical payload (and
    the request). ``canonical_type`` defaults to the requested type.
    ``scopes`` are the grant scopes accepted (default both); ``standing``
    allows standing agent grants; ``max_ttl_seconds`` (1 to 31536000) offers
    finite grants up to that many seconds, and without it a finite request is
    ``request_invalid``; ``min_ttl_seconds`` (1 to ``max_ttl_seconds``)
    refuses shorter finite requests. Either TTL bound out of range answers
    ``ttl_out_of_range`` with ``max_ttl_seconds``. ``approval_options`` are at
    most 8 distinct presets, each satisfying these rules; the one equal to the
    requested option is not offered. Invalid rules raise ``ValueError`` here.
    """

    payload: JSONValue | Canonicalizer
    title: Derived
    summary: Derived
    scopes: Collection[Scope] = frozenset({"session", "agent"})
    standing: bool = False
    max_ttl_seconds: int | None = None
    approval_options: Sequence[ApprovalOption] = ()
    canonical_type: str | None = None
    additional_data: JSONValue | Callable[..., JSONValue] = None
    min_ttl_seconds: int | None = None

    def __post_init__(self) -> None:
        scopes = set(self.scopes) if not isinstance(self.scopes, str) else {self.scopes}
        if not scopes or not scopes <= {"session", "agent"}:
            raise ValueError("scopes is a non-empty set of session and agent")
        if type(self.standing) is not bool:
            raise ValueError("standing is a boolean")
        if self.max_ttl_seconds is not None and (
            type(self.max_ttl_seconds) is not int
            or not 1 <= self.max_ttl_seconds <= MAXIMUM_FINITE_TTL_SECONDS
        ):
            raise ValueError("max_ttl_seconds is 1 to 31536000")
        if self.min_ttl_seconds is not None and (
            type(self.min_ttl_seconds) is not int
            or self.max_ttl_seconds is None
            or not 1 <= self.min_ttl_seconds <= self.max_ttl_seconds
        ):
            raise ValueError("min_ttl_seconds is 1 to max_ttl_seconds")
        if not self.standing and self.max_ttl_seconds is None:
            raise ValueError("the row accepts no grant: allow standing or set max_ttl_seconds")
        if self.canonical_type is not None and not _byte_length(self.canonical_type, 1, 128):
            raise ValueError("canonical_type is 1 to 128 bytes")
        for name in ("title", "summary"):
            value = getattr(self, name)
            if isinstance(value, str):
                if not value:
                    raise ValueError(f"{name} is not empty")
            elif callable(value):
                _arity(value, name)
            else:
                raise ValueError(f"{name} is a string or a callable")
        if callable(self.payload):
            _arity(self.payload, "payload")
        if callable(self.additional_data):
            _arity(self.additional_data, "additional_data")
        options = list(self.approval_options)
        if len(options) > MAXIMUM_APPROVAL_OPTIONS:
            raise ValueError("at most 8 approval options")
        seen: set[tuple[str, bool, int | None]] = set()
        for option in options:
            if (
                not isinstance(option, ApprovalOption)
                or not _byte_length(option.label, 1, 80)
                or not _option_valid(option.scope, option.standing, option.ttl_seconds)
                or not self.permits(option.scope, option.standing, option.ttl_seconds)
            ):
                raise ValueError("every approval option is valid and satisfies the row's rules")
            if option.key() in seen:
                raise ValueError("approval options are distinct")
            seen.add(option.key())

    def permits(self, scope: str, standing: bool, ttl_seconds: int | None) -> bool:
        """Whether a grant option satisfies this row's scope, standing, and TTL rules."""
        if scope not in set(self.scopes):
            return False
        if standing:
            return self.standing
        return (
            self.max_ttl_seconds is not None
            and ttl_seconds is not None
            and (self.min_ttl_seconds or 1) <= ttl_seconds <= self.max_ttl_seconds
        )


def _derive(value: Any, payload: JSONValue, request: ValidationRequest) -> Any:
    return _call(value, _arity(value, "derived"), payload, request) if callable(value) else value


def _finish(
    request: ValidationRequest, policy: GrantPolicy, canonical: JSONValue
) -> ValidationResult:
    if isinstance(canonical, Reject):
        return canonical
    if canonical is None:
        return Reject("capability_invalid")
    requested = request.requested
    if requested.scope not in set(policy.scopes):
        return Reject("scope_unsupported")
    if requested.standing:
        if not policy.standing:
            return Reject("standing_unsupported")
    elif policy.max_ttl_seconds is None:
        # A finite request for a standing-only capability.
        return Reject("request_invalid")
    elif (
        requested.ttl_seconds is None
        or requested.ttl_seconds > policy.max_ttl_seconds
        or requested.ttl_seconds < (policy.min_ttl_seconds or 1)
    ):
        return Reject("ttl_out_of_range", policy.max_ttl_seconds)
    return Accept(
        canonical_type=policy.canonical_type or request.type,
        canonical_payload=canonical,
        display=Display(
            _derive(policy.title, canonical, request), _derive(policy.summary, canonical, request)
        ),
        approval_options=tuple(
            option for option in policy.approval_options if option.key() != requested.key()
        ),
        additional_data=_derive(policy.additional_data, canonical, request),
    )


async def _finish_async(
    request: ValidationRequest, policy: GrantPolicy, pending: Awaitable[Any]
) -> ValidationResult:
    return _finish(request, policy, await pending)


def evaluate_grant_policy(
    request: ValidationRequest, policy: GrantPolicy
) -> ValidationResult | Awaitable[ValidationResult]:
    """Apply one ``GrantPolicy`` to a decoded request, in order: payload,
    scope, standing, finite rules. Awaitable when the canonicalizer is async."""
    if callable(policy.payload):
        canonical = _call(
            policy.payload, _arity(policy.payload, "payload"), request.payload, request
        )
        if inspect.isawaitable(canonical):
            return _finish_async(request, policy, canonical)
    elif _same_json(request.payload, policy.payload):
        canonical = policy.payload
    else:
        return Reject("capability_invalid")
    return _finish(request, policy, canonical)


def grant_table_policy(
    table: Mapping[str, GrantPolicy],
) -> Callable[[ValidationRequest], ValidationResult | Awaitable[ValidationResult]]:
    """A validation policy from a per-type table. Unknown types are
    ``capability_invalid``; unsupported scope, standing, or TTL produce the
    matching rejection code. Every entry must be a ``GrantPolicy``."""
    entries = dict(table)
    if not entries or not all(
        isinstance(name, str) and isinstance(entry, GrantPolicy) for name, entry in entries.items()
    ):
        raise ValueError("a grant table maps capability types to GrantPolicy entries")

    def policy(request: ValidationRequest) -> ValidationResult | Awaitable[ValidationResult]:
        entry = entries.get(request.type)
        if entry is None:
            return Reject("capability_invalid")
        return evaluate_grant_policy(request, entry)

    return policy


def standing_access_policy(
    service_id: str, summary: str, title: str | None = None
) -> Callable[[ValidationRequest], ValidationResult | Awaitable[ValidationResult]]:
    """The standard answer: accept ``<service_id>.access`` with payload
    ``{"resource": <service_id>}`` as a standing agent grant, with no approval
    options. Every rejection carries a code: another type or payload is
    ``capability_invalid``, a session request ``scope_unsupported``, and a
    finite agent request ``request_invalid`` (as is a malformed body, which
    ``handle_validation`` rejects before any policy runs). An empty ``title``
    selects ``<service_id> access``; an invalid ``service_id`` or an empty
    ``summary`` raises ``ValueError``."""
    if not isinstance(service_id, str) or SERVICE_ID.fullmatch(service_id) is None:
        raise ValueError("service_id must match [a-z0-9][a-z0-9_-]{0,63}")
    return grant_table_policy(
        {
            service_id + ".access": GrantPolicy(
                payload={"resource": service_id},
                title=title or service_id + " access",
                summary=summary,
                scopes=frozenset({"agent"}),
                standing=True,
            )
        }
    )


# Revocation ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RevocationNotice:
    """A revocation push. ``revoked_at`` is Unix seconds when given."""

    grant_id: str
    revoked_at: int | None = None
    reason: str | None = None
    extra: Mapping[str, JSONValue] = field(default_factory=dict)


RevocationHook: TypeAlias = Callable[[RevocationNotice], Awaitable[None] | None]


def parse_revocation(body: bytes) -> RevocationNotice:
    """Leniently parse a revocation body; raises ``ResourceError(400,
    "revocation_invalid")``. Unknown members are kept in ``extra``."""
    invalid = ResourceError(400, "revocation_invalid")
    try:
        value = strict_loads(body)
    except ValueError:
        raise invalid from None
    if not isinstance(value, dict):
        raise invalid
    grant_id, revoked_at, reason = (
        value.get("grant_id"),
        value.get("revoked_at"),
        value.get("reason"),
    )
    if not isinstance(grant_id, str) or not grant_id:
        raise invalid
    if reason is not None and not isinstance(reason, str):
        raise invalid
    unix: int | None
    if revoked_at is None or type(revoked_at) is int:
        unix = revoked_at
    elif isinstance(revoked_at, str) and _RFC3339.fullmatch(revoked_at):
        text = revoked_at.upper().replace("Z", "+00:00")
        fraction = re.search(r"\.(\d+)", text)
        if fraction is not None:  # datetime takes at most microseconds
            text = text.replace(fraction[0], "." + fraction[1][:6].ljust(6, "0"))
        try:
            unix = int(datetime.fromisoformat(text).timestamp() // 1)
        except (ValueError, OverflowError):
            raise invalid from None
    else:
        raise invalid
    extra = {
        key: item for key, item in value.items() if key not in ("grant_id", "revoked_at", "reason")
    }
    return RevocationNotice(grant_id, unix, reason, extra)


async def handle_revocation(
    config: ResourceConfig,
    on_revocation: RevocationHook | None,
    method: str,
    headers: Headers,
    read_body: BodyReader,
) -> Response:
    """``POST /.well-known/nebartva/revocations``.

    Order: method ``POST`` (else 405), callback credential (401, before the
    body is read), body at most 16 KiB (413), lenient parse (400), then the
    hook. 204 once the hook returns; a hook failure answers 503 so the
    authority retries.
    """
    if method != "POST":
        return Response.json(405, {"error": "method_not_allowed"}, (("allow", "POST"),))
    try:
        check_callback(config, headers)
        body = await read_body(REVOCATION_BODY_LIMIT)
        notice = parse_revocation(body)
    except BodyTooLarge:
        return Response.json(413, {"error": "revocation_too_large"})
    except ResourceError as error:
        return Response.json(error.status or 400, error.body())
    if on_revocation is not None:
        try:
            await _maybe_await(on_revocation(notice))
        except Exception:
            return Response.json(503, {"error": "revocation_unavailable"})
    return Response(204, headers=(("cache-control", "no-store"),))


def revocation_handler(
    config: ResourceConfig, on_revocation: RevocationHook | None = None
) -> Callable[[str, Headers, BodyReader], Awaitable[Response]]:
    """Bind ``handle_revocation`` to a configuration and optional hook."""

    async def handler(method: str, headers: Headers, read_body: BodyReader) -> Response:
        return await handle_revocation(config, on_revocation, method, headers, read_body)

    return handler
