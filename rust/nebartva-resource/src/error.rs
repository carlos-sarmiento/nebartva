//! Errors that map to the HTTP answers in the specification's error table.

use std::fmt;

use http::StatusCode;
use serde_json::{Map, Value, json};

use crate::authorizer::Principal;
use crate::capability::Capability;

/// The error categories. The status and category are the contract; messages
/// are not.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum ErrorCategory {
    /// No `Nebartva-Request` header (401).
    AttestationRequired,
    /// The attestation or a selected header is empty, repeated, or padded (401).
    HeadersInvalid,
    /// `/v1/request-authenticate` answered `authenticated: false` (401).
    IdentityInvalid,
    /// The authority repeated its recorded answer for an exact replay of an
    /// attestation already used (401); the caller needs a fresh one.
    ReplayDetected,
    /// An authority denial, or an allow refused by the decision policy (403).
    GrantRequired,
    /// Transport failure, timeout, non-200, redirect, oversized or malformed
    /// answer, or a clock failure (503).
    AuthorityUnavailable,
    /// The body is over the route's buffering limit (413).
    RequestTooLarge,
    /// The client disconnected or the body could not be read (400).
    RequestIncomplete,
    /// The binding fails local validation; the authority is not called (400).
    RequestInvalid,
    /// The callback credential is missing, malformed, or wrong (401).
    CallbackUnauthorized,
    /// The revocation body is not a valid notice (400).
    RevocationInvalid,
    /// The revocation body is over 16 KiB (413).
    RevocationTooLarge,
    /// A validation policy produced an answer the authority would reject (500).
    ValidationResponseInvalid,
    /// `grant_status` for a grant the authority does not know (404).
    GrantNotFound,
    /// A streamed body differs from the precomputed digest it was authorized
    /// with (400).
    BodyDigestMismatch,
    /// A validation policy failed, for example live state unavailable (503).
    ValidationUnavailable,
    /// The revocation hook failed; the authority retries (503).
    RevocationUnavailable,
    /// A callback request whose method is not `POST` (405).
    MethodNotAllowed,
    /// The service asked for the raw session ID and its registration does
    /// not permit it (500).
    SessionIdNotPermitted,
    /// The service asked for the principal on denials and is not a relay
    /// whose registration permits it (500).
    PrincipalOnDenialNotPermitted,
    /// A Nebartva service identity called an MCP path, or asked for the raw
    /// session ID it cannot have (403). MCP is for agents, and a service
    /// identity has no session; it uses the service's HTTP API.
    ServiceIdentityHttpOnly,
    /// A usage error: an invalid capability or decision policy, refused
    /// before any request (500).
    InternalError,
}

impl ErrorCategory {
    /// The category's wire name, for example `grant_required`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttestationRequired => "attestation_required",
            Self::HeadersInvalid => "headers_invalid",
            Self::IdentityInvalid => "identity_invalid",
            Self::ReplayDetected => "replay_detected",
            Self::GrantRequired => "grant_required",
            Self::AuthorityUnavailable => "authority_unavailable",
            Self::RequestTooLarge => "request_too_large",
            Self::RequestIncomplete => "request_incomplete",
            Self::CallbackUnauthorized => "callback_unauthorized",
            Self::RevocationInvalid => "revocation_invalid",
            Self::RevocationTooLarge => "revocation_too_large",
            Self::ValidationResponseInvalid => "validation_response_invalid",
            Self::RequestInvalid => "request_invalid",
            Self::GrantNotFound => "grant_not_found",
            Self::BodyDigestMismatch => "body_digest_mismatch",
            Self::ValidationUnavailable => "validation_unavailable",
            Self::RevocationUnavailable => "revocation_unavailable",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::SessionIdNotPermitted => "session_id_not_permitted",
            Self::PrincipalOnDenialNotPermitted => "principal_on_denial_not_permitted",
            Self::ServiceIdentityHttpOnly => "service_identity_http_only",
            Self::InternalError => "internal_error",
        }
    }

    /// The HTTP status this category answers with.
    pub const fn status(self) -> StatusCode {
        match self {
            Self::AttestationRequired
            | Self::HeadersInvalid
            | Self::IdentityInvalid
            | Self::ReplayDetected
            | Self::CallbackUnauthorized => StatusCode::UNAUTHORIZED,
            Self::GrantRequired | Self::ServiceIdentityHttpOnly => StatusCode::FORBIDDEN,
            Self::AuthorityUnavailable
            | Self::RevocationUnavailable
            | Self::ValidationUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::RequestTooLarge | Self::RevocationTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::RequestIncomplete
            | Self::RequestInvalid
            | Self::RevocationInvalid
            | Self::BodyDigestMismatch => StatusCode::BAD_REQUEST,
            Self::GrantNotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::ValidationResponseInvalid
            | Self::SessionIdNotPermitted
            | Self::PrincipalOnDenialNotPermitted
            | Self::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for ErrorCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a route's [`DecisionPolicy`](crate::DecisionPolicy) refused an allow.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum PolicyRefusal {
    /// The allow came from an agent-scope grant; the route needs a session grant.
    SessionScopeRequired,
    /// The grant is standing or outlives `max_remaining_ttl_seconds`.
    RemainingTtlExceeded,
    /// The grant is standing and the route refuses standing allows.
    StandingRefused,
}

impl PolicyRefusal {
    /// The refusal's reason, the same in every package: the error's
    /// [`ResourceError::reason`] and the 403 body's `reason`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionScopeRequired => "session_scope_required",
            Self::RemainingTtlExceeded => "remaining_ttl_exceeded",
            Self::StandingRefused => "standing_refused",
        }
    }
}

/// A request or callback failure. It never carries tokens, attestations,
/// request bodies, or authority response bodies: only the category, the
/// authority's short denial reason, and the non-secret capability asked for.
#[derive(Clone, Debug, PartialEq)]
pub struct ResourceError {
    category: ErrorCategory,
    reason: Option<String>,
    service_id: Option<String>,
    capability: Option<Box<Capability>>,
    refusal: Option<PolicyRefusal>,
    principal: Option<Box<Principal>>,
}

impl ResourceError {
    /// An error of `category` without detail.
    pub fn new(category: ErrorCategory) -> Self {
        Self {
            category,
            reason: None,
            service_id: None,
            capability: None,
            refusal: None,
            principal: None,
        }
    }

    pub(crate) fn grant_required(
        service_id: &str,
        capability: Capability,
        reason: Option<String>,
        refusal: Option<PolicyRefusal>,
    ) -> Self {
        Self {
            category: ErrorCategory::GrantRequired,
            // A local refusal is reported as the reason, like an authority's.
            reason: reason.or_else(|| refusal.map(|refusal| refusal.as_str().to_owned())),
            service_id: Some(service_id.to_owned()),
            capability: Some(Box::new(capability)),
            refusal,
            principal: None,
        }
    }

    pub(crate) fn with_reason(mut self, reason: Option<String>) -> Self {
        self.reason = reason;
        self
    }

    pub(crate) fn with_principal(mut self, principal: Option<Principal>) -> Self {
        self.principal = principal.map(Box::new);
        self
    }

    /// The verified principal of an authority denial, set only when the call
    /// opted in with `include_principal_on_denial` and the authority returned
    /// one. It is never part of [`ResourceError::body`].
    pub fn principal(&self) -> Option<&Principal> {
        self.principal.as_deref()
    }

    /// The error category.
    pub fn category(&self) -> ErrorCategory {
        self.category
    }

    /// The HTTP status to answer with.
    pub fn status(&self) -> StatusCode {
        self.category.status()
    }

    /// The authority's denial reason on a 403, such as `no_matching_grant`.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// The service ID the denied capability belongs to, on a 403.
    pub fn service_id(&self) -> Option<&str> {
        self.service_id.as_deref()
    }

    /// The capability that was asked for, on a 403.
    pub fn capability(&self) -> Option<&Capability> {
        self.capability.as_deref()
    }

    /// The local decision-policy refusal, when the authority allowed but the
    /// route's policy did not.
    pub fn refusal(&self) -> Option<PolicyRefusal> {
        self.refusal
    }

    /// The default JSON error body: `{"error": "<category>"}`, plus on a 403
    /// the `service`, `type`, `payload`, and `reason` (the authority's, or
    /// the local decision policy's) so an agent can request the exact grant.
    pub fn body(&self) -> Value {
        let mut body = Map::new();
        body.insert("error".into(), json!(self.category.as_str()));
        if self.category == ErrorCategory::GrantRequired {
            if let Some(service) = &self.service_id {
                body.insert("service".into(), json!(service));
            }
            if let Some(capability) = &self.capability {
                body.insert("type".into(), json!(capability.capability_type()));
                body.insert("payload".into(), capability.payload().clone());
            }
            if let Some(reason) = &self.reason {
                body.insert("reason".into(), json!(reason));
            }
        }
        Value::Object(body)
    }
}

impl From<ErrorCategory> for ResourceError {
    fn from(category: ErrorCategory) -> Self {
        Self::new(category)
    }
}

impl fmt::Display for ResourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nebartva: {}", self.category)?;
        if let Some(reason) = &self.reason {
            write!(f, " ({reason})")?;
        }
        if let Some(refusal) = self.refusal {
            write!(f, " ({})", refusal.as_str())?;
        }
        Ok(())
    }
}

impl std::error::Error for ResourceError {}

/// A rendered refusal, framework-neutral: what every adapter sends.
#[derive(Clone, Debug, PartialEq)]
pub struct RenderedError {
    /// The HTTP status.
    pub status: StatusCode,
    /// `Content-Type: application/json` and `Cache-Control: no-store`.
    pub headers: http::HeaderMap,
    /// The JSON body.
    pub body: Value,
}

fn rendered(status: StatusCode, body: Value) -> RenderedError {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    RenderedError {
        status,
        headers,
        body,
    }
}

/// The default rendering: the error's status and [`ResourceError::body`].
pub fn render_json(error: &ResourceError) -> RenderedError {
    rendered(error.status(), error.body())
}

/// The JSON-RPC rendering: a call that carries an `id` (including a null one)
/// gets a JSON-RPC error with `code`, `message` (the category), and `data`
/// (the default body), at `http_status` or the error's own status. A
/// notification or a body that is not one call gets [`render_json`].
pub fn render_jsonrpc(
    error: &ResourceError,
    call: Option<&crate::discovery::JsonRpcCall>,
    code: i64,
    http_status: Option<StatusCode>,
) -> RenderedError {
    let Some(id) = call.and_then(|call| call.id.clone()) else {
        return render_json(error);
    };
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": error.category().as_str(), "data": error.body()},
    });
    rendered(http_status.unwrap_or(error.status()), body)
}
