"""Shared value types, grammars, and strict JSON decoding."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, TypeAlias

from ._errors import PrincipalError

JSONValue: TypeAlias = Any
Scope = Literal["session", "agent"]

SERVICE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.ASCII)
# A registered agent ID, or a principal issuer's prefix, a dot, and a suffix,
# for example ``ilekun.clover-laptop``.
AGENT_ID = re.compile(
    r"[a-z0-9][a-z0-9_-]{0,63}|[a-z0-9][a-z0-9_-]{0,62}\.[a-z0-9-]{1,64}", re.ASCII
)
RUNTIME_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.ASCII)
# The authority's grammar: a source of 1 to 32 lowercase letters and digits,
# optionally followed by -subagent, then a key.
REQUEST_CHANNEL = re.compile(
    r"[a-z][a-z0-9]{0,31}(?:-subagent)?:[A-Za-z0-9][A-Za-z0-9._-]{0,127}", re.ASCII
)
# An authority reason worth echoing; anything else is dropped.
REASON = re.compile(r"[a-z0-9_]{1,64}", re.ASCII)
MAXIMUM_CAPABILITY_TYPE_BYTES = 128
BODY_SHA256 = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]", re.ASCII)
PRINCIPAL_MEMBERS = frozenset({"agent_id", "runtime_id", "session_fingerprint", "relay_id"})
# The raw session ID, present only when the request set include_session_id.
MAXIMUM_SESSION_ID_BYTES = 512


@dataclass(frozen=True, slots=True)
class Capability:
    """The exact grant a request needs.

    ``payload`` is any JSON value (usually an object). It is always asked by
    session; the authority answers from a session grant or the agent's grant.
    ``allow_target_subset`` and ``allow_field_subset`` are sent only when set.
    ``type`` is 1 to 128 UTF-8 bytes and ``payload`` must encode as strict
    JSON; anything else raises ``ValueError`` here, before any request.
    """

    type: str
    payload: JSONValue
    allow_target_subset: bool = False
    allow_field_subset: bool = False

    def __post_init__(self) -> None:
        if (
            not isinstance(self.type, str)
            or not 1
            <= len(self.type.encode("utf-8", "surrogatepass"))
            <= MAXIMUM_CAPABILITY_TYPE_BYTES
        ):
            raise ValueError("a capability type is 1 to 128 bytes")
        try:
            dumps(self.payload)
        except (TypeError, ValueError):
            raise ValueError("a capability payload must encode as strict JSON") from None

    @classmethod
    def default(cls, service_id: str) -> Capability:
        """``<service_id>.access`` with payload ``{"resource": <service_id>}``."""
        return cls(service_id + ".access", {"resource": service_id})

    def wire(self) -> dict[str, JSONValue]:
        value: dict[str, JSONValue] = {
            "type": self.type,
            "payload": self.payload,
            "scope": "session",
        }
        if self.allow_target_subset:
            value["allow_target_subset"] = True
        if self.allow_field_subset:
            value["allow_field_subset"] = True
        return value


@dataclass(frozen=True, slots=True)
class Principal:
    """The identity the authority verified. Never decoded from an attestation.

    ``session_id`` is the raw session ID (the inbound session for a relayed
    attestation), present only when the request set ``include_session_id``
    and the service's registration permits it.
    """

    agent_id: str
    runtime_id: str
    session_fingerprint: str
    relay_id: str | None = None
    session_id: str | None = None

    def as_dict(self) -> dict[str, str]:
        value = {
            "agent_id": self.agent_id,
            "runtime_id": self.runtime_id,
            "session_fingerprint": self.session_fingerprint,
        }
        if self.relay_id is not None:
            value["relay_id"] = self.relay_id
        if self.session_id is not None:
            value["session_id"] = self.session_id
        return value


SERVICE_IDENTITY_PREFIX = "service."


def is_service_identity_id(agent_id: str) -> bool:
    """Whether ``agent_id`` names a Nebartva service identity (``service.<id>``).

    A service identity calls a service's HTTP API; it is refused on MCP paths.
    """
    return agent_id.startswith(SERVICE_IDENTITY_PREFIX)


def _string(value: object, pattern: re.Pattern[str] | None = None) -> bool:
    if not isinstance(value, str):
        return False
    return bool(value) if pattern is None else pattern.fullmatch(value) is not None


def _session_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and len(value.encode("utf-8", "surrogatepass")) <= MAXIMUM_SESSION_ID_BYTES
    )


def parse_principal(value: object, *, include_session_id: bool = False) -> Principal:
    """Validate a ``principal`` member: exactly ``agent_id``, ``runtime_id``,
    ``session_fingerprint``, and optional string ``relay_id``. With
    ``include_session_id`` it must also carry ``session_id``, a non-empty
    string of at most 512 UTF-8 bytes; without it a ``session_id`` is invalid.

    Raises ``PrincipalError`` for anything else.
    """
    members = PRINCIPAL_MEMBERS | {"session_id"} if include_session_id else PRINCIPAL_MEMBERS
    if not isinstance(value, Mapping) or not set(value) <= members:
        raise PrincipalError("principal_invalid")
    session_id = value.get("session_id")
    if include_session_id and not _session_id(session_id):
        raise PrincipalError("principal_invalid")
    agent, runtime = value.get("agent_id"), value.get("runtime_id")
    fingerprint, relay = value.get("session_fingerprint"), value.get("relay_id")
    if (
        not isinstance(agent, str)
        or AGENT_ID.fullmatch(agent) is None
        or not isinstance(runtime, str)
        or RUNTIME_ID.fullmatch(runtime) is None
        or not isinstance(fingerprint, str)
        or not fingerprint
        or ("relay_id" in value and not isinstance(relay, str))
    ):
        raise PrincipalError("principal_invalid")
    return Principal(
        agent,
        runtime,
        fingerprint,
        relay if isinstance(relay, str) else None,
        session_id if include_session_id else None,
    )


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _no_constant(name: str) -> Any:
    raise ValueError("non-standard JSON constant")


def strict_loads(data: bytes) -> JSONValue:
    """Decode UTF-8 JSON, rejecting duplicate members at any depth and the
    non-standard ``NaN``/``Infinity`` constants. Raises ``ValueError``."""
    try:
        text = data.decode("utf-8")
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_no_constant)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None


def dumps(value: JSONValue) -> bytes:
    """Compact UTF-8 JSON. Raises ``ValueError``/``TypeError`` for non-JSON values."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
