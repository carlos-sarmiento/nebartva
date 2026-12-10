"""Errors raised by the resource package.

Status and category are the contract. Messages and bodies never
contain tokens, attestations, request bodies, or authority response bodies.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from ._types import Capability, Principal

Category = Literal[
    "attestation_required",
    "headers_invalid",
    "identity_invalid",
    "replay_detected",
    "grant_required",
    "authority_unavailable",
    "request_too_large",
    "request_incomplete",
    "request_invalid",
    "callback_unauthorized",
    "revocation_invalid",
    "revocation_too_large",
    "validation_response_invalid",
    "grant_not_found",
    "body_digest_mismatch",
    "validation_unavailable",
    "revocation_unavailable",
    "method_not_allowed",
    "config_invalid",
    "session_id_not_permitted",
    "principal_on_denial_not_permitted",
    "service_identity_http_only",
    "internal_error",
]

# The reason a decision policy gives when it refuses an allow; the same names
# in every package, carried as ``reason`` and in the 403 body.
PolicyRule = Literal["session_scope_required", "remaining_ttl_exceeded", "standing_refused"]


class ResourceError(Exception):
    """A request, callback, or configuration that the package refuses.

    ``status`` is the HTTP status to answer with (``None`` for startup errors).
    On a 403, ``reason`` is the authority's denial reason (when it is 1 to 64
    lowercase letters, digits, and underscores) or, when a route's decision
    policy refused an allow, the policy's reason, which ``refused_by`` also
    names. On a 401 ``identity_invalid`` it is the authority's reason under
    the same grammar; it is never rendered there. ``capability`` and
    ``service_id`` describe the exact grant to request. ``principal`` is the
    verified principal of a denial, set only when the call opted in with
    ``include_principal_on_denial`` and the authority returned one. It never
    appears in ``body()``.
    """

    def __init__(
        self,
        status: int | None,
        category: Category,
        *,
        reason: str | None = None,
        capability: Capability | None = None,
        service_id: str | None = None,
        refused_by: PolicyRule | None = None,
        detail: str | None = None,
        principal: Principal | None = None,
    ) -> None:
        self.status = status
        self.category: Category = category
        self.reason = reason
        self.capability = capability
        self.service_id = service_id
        self.refused_by: PolicyRule | None = refused_by
        self.detail = detail
        self.principal = principal
        super().__init__(category if detail is None else f"{category}: {detail}")

    def body(self) -> dict[str, object]:
        """The default JSON error body: ``{"error": category}``.

        A 403 adds the non-secret ``service``, ``type``, ``payload``, and the
        authority ``reason`` (when it gave one) so an agent can request the
        exact grant.
        """
        body: dict[str, object] = {"error": self.category}
        if self.status == 403 and self.capability is not None:
            if self.service_id is not None:
                body["service"] = self.service_id
            body["type"] = self.capability.type
            body["payload"] = self.capability.payload
            if self.reason:
                body["reason"] = self.reason
        return body


class ConfigError(ResourceError, ValueError):
    """The ``nebartva`` block is invalid. The message never holds secrets."""

    def __init__(self, detail: str) -> None:
        super().__init__(None, "config_invalid", detail=detail)


class ValidationResponseError(ResourceError):
    """A validation policy produced an answer the authority would reject (500)."""

    def __init__(self, detail: str) -> None:
        super().__init__(500, "validation_response_invalid", detail=detail)


class PrincipalError(ValueError):
    """A principal that does not match the verified-principal grammar."""


class DurationError(ValueError):
    """A value that is not a duration string."""
