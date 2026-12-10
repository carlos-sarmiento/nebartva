"""Nebartva resource-service authorization.

Authorize every agent request online against the Nebartva authority and answer
its grant callbacks. Identity comes only from the authority's verified
principal, never from decoding the attestation.

The core (``Authorizer``, ``observe``, ``is_discovery``, the callback
handlers) is framework-agnostic; ``nebartva_resource.asgi`` holds the ASGI
middleware and callback app, and ``nebartva_resource.fastapi`` a FastAPI
dependency.
"""

from importlib.metadata import PackageNotFoundError, version

from ._authorizer import (
    AUTHENTICATION_VERSION,
    AUTHORIZATION_VERSION,
    Authentication,
    Authorization,
    Authorizer,
    Coverage,
    DecisionPolicy,
    DiscoveryMode,
    GrantStatus,
    ResponseDetail,
    Verified,
)
from ._callbacks import (
    Accept,
    ApprovalOption,
    BodyReader,
    BodyTooLarge,
    Display,
    GrantPolicy,
    Reject,
    RejectionCode,
    RequestedOption,
    Response,
    RevocationHook,
    RevocationNotice,
    ValidationPolicy,
    ValidationRequest,
    ValidationResult,
    build_validation_answer,
    check_callback,
    decode_validation_request,
    evaluate_grant_policy,
    grant_table_policy,
    handle_revocation,
    handle_validation,
    parse_revocation,
    revocation_handler,
    standing_access_policy,
    validation_handler,
)
from ._config import (
    NebartvaConfig,
    ResourceConfig,
    load_config,
    parse_duration,
    read_ca_file,
    read_token_file,
)
from ._errors import (
    Category,
    ConfigError,
    DurationError,
    PolicyRule,
    PrincipalError,
    ResourceError,
    ValidationResponseError,
)
from ._facts import (
    DigestVerifier,
    DiscoveryOptions,
    JsonRpcCall,
    ObservedRequest,
    RequestFacts,
    body_digest,
    check_body_digest,
    is_discovery,
    observe,
    parse_jsonrpc,
    routing_path,
    verified_chunks,
)
from ._trust import TRUST_ROOTS_PEM, TRUST_ROOTS_VERSION
from ._types import (
    SERVICE_IDENTITY_PREFIX,
    Capability,
    Principal,
    Scope,
    is_service_identity_id,
    parse_principal,
)

try:
    __version__ = version("nebartva-resource")
except PackageNotFoundError:  # running from a source checkout
    __version__ = "0+source"

__all__ = [
    "AUTHENTICATION_VERSION",
    "AUTHORIZATION_VERSION",
    "SERVICE_IDENTITY_PREFIX",
    "TRUST_ROOTS_PEM",
    "TRUST_ROOTS_VERSION",
    "Accept",
    "ApprovalOption",
    "Authentication",
    "Authorization",
    "Authorizer",
    "BodyReader",
    "BodyTooLarge",
    "Capability",
    "Category",
    "ConfigError",
    "Coverage",
    "DecisionPolicy",
    "DigestVerifier",
    "DiscoveryMode",
    "DiscoveryOptions",
    "Display",
    "DurationError",
    "GrantPolicy",
    "GrantStatus",
    "JsonRpcCall",
    "NebartvaConfig",
    "ObservedRequest",
    "PolicyRule",
    "Principal",
    "PrincipalError",
    "Reject",
    "RejectionCode",
    "RequestFacts",
    "RequestedOption",
    "ResourceConfig",
    "ResourceError",
    "Response",
    "ResponseDetail",
    "RevocationHook",
    "RevocationNotice",
    "Scope",
    "ValidationPolicy",
    "ValidationRequest",
    "ValidationResponseError",
    "ValidationResult",
    "Verified",
    "__version__",
    "body_digest",
    "build_validation_answer",
    "check_body_digest",
    "check_callback",
    "decode_validation_request",
    "evaluate_grant_policy",
    "grant_table_policy",
    "handle_revocation",
    "handle_validation",
    "is_discovery",
    "is_service_identity_id",
    "load_config",
    "observe",
    "parse_duration",
    "parse_jsonrpc",
    "parse_principal",
    "parse_revocation",
    "read_ca_file",
    "read_token_file",
    "revocation_handler",
    "routing_path",
    "standing_access_policy",
    "validation_handler",
    "verified_chunks",
]
