//! Fail-closed Nebartva authorization for resource services.
//!
//! Every Nebartva resource service authorizes each agent request online
//! against the authority and answers the authority's grant callbacks. This
//! crate is the Rust implementation of that contract, checked against the
//! shared conformance vectors.
//!
//! - [`ResourceConfig`] decodes the `nebartva` block (inline or
//!   file tokens, `timeout` duration).
//! - [`Authorizer::verify`] observes the request, classifies grant-free MCP
//!   discovery, calls `/v1/request-authorize` or `/v1/request-authenticate`,
//!   validates the answer strictly, applies the route's [`DecisionPolicy`],
//!   and returns the authority's verified [`Principal`]. Identity never comes
//!   from decoding the attestation.
//! - [`check_callback`], [`handle_validation`], and [`handle_revocation`]
//!   serve `/.well-known/nebartva/validate` and `/revocations`, with the
//!   built-in [`standing_access_policy`] and [`grant_table_policy`] and an
//!   answer builder that refuses answers the authority would reject.
//! - The `axum` feature (default) adds [`axum::NebartvaLayer`] and
//!   [`axum::callback_router`].
//!
//! ```no_run
//! # #[cfg(feature = "reqwest")]
//! # async fn example(request: http::Request<bytes::Bytes>) -> Result<(), Box<dyn std::error::Error>> {
//! use nebartva_resource::{Authorizer, Capability, RequestFacts, ResourceConfig, VerifyOptions};
//! use serde_json::json;
//!
//! let config = ResourceConfig::from_value(json!({
//!     "authority_url": "https://nebartva.example.test",
//!     "service_id": "example",
//!     "service_token_file": "/run/secrets/nebartva-service-token",
//!     "validation_token_file": "/run/secrets/nebartva-validation-token",
//! }))?;
//! let authorizer = Authorizer::new(config)?;
//! let facts = RequestFacts::from_request(&request);
//! let options = VerifyOptions::new()
//!     .capability(Capability::new("example.restart", json!({"container": "web"})));
//! let authorization = authorizer.authorize(&facts, &options).await?;
//! println!("allowed for {}", authorization.principal.agent_id);
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod authorizer;
mod callback;
mod capability;
mod config;
mod discovery;
mod error;
mod facts;
mod grammar;
mod strict_json;
mod transport;
mod trust;

#[cfg(feature = "axum")]
mod axum_adapter;

/// The axum 0.8 adapter (feature `axum`).
#[cfg(feature = "axum")]
pub mod axum {
    pub use crate::axum_adapter::{
        DEFAULT_BODY_LIMIT, DenialRenderer, JsonDenialRenderer, JsonRpcDenialRenderer,
        MAX_BODY_LIMIT, NebartvaLayer, NebartvaService, Route, RouteResolver, VerifiedBody,
        VerifiedBodyError, callback_router, error_response, serve_revocation, serve_validation,
    };
}

pub use authorizer::{
    Authentication, Authorization, Authorizer, Coverage, GrantScope, GrantStatus,
    MAX_AUTHORITY_RESPONSE_BYTES, MAX_SESSION_ID_BYTES, Mode, Principal, PrincipalInvalid,
    SERVICE_IDENTITY_PREFIX, Verified, VerifyOptions, is_service_identity_id,
};
pub use callback::{
    Accept, ApprovalOption, AsyncPolicy, CallbackResponse, Canonical, Canonicalizer, Data, Display,
    GrantOption, GrantPolicy, GrantPolicyError, GrantTablePolicy, HookError, MAX_APPROVAL_OPTIONS,
    MAX_FINITE_TTL_SECONDS, MAX_REVOCATION_BODY_BYTES, MAX_VALIDATION_BODY_BYTES, REVOCATIONS_PATH,
    Reject, RejectionCode, RevocationHook, RevocationNotice, ScopeRule, StandingAccessPolicy, Text,
    VALIDATE_PATH, ValidationPolicy, ValidationRequest, ValidationResult, async_policy,
    build_validation_answer, check_callback, grant_table_policy, handle_revocation,
    handle_validation, parse_revocation, standing_access_policy,
};
pub use capability::{Capability, DecisionPolicy};
pub use config::{
    ConfigError, DEFAULT_TIMEOUT, DurationError, MAX_CA_FILE_BYTES, MAX_TIMEOUT, ResourceConfig,
    SecretToken, parse_duration,
};
pub use discovery::{BASE_DISCOVERY_METHODS, DiscoveryOptions, JsonRpcCall, is_discovery};
pub use error::{
    ErrorCategory, PolicyRefusal, RenderedError, ResourceError, render_json, render_jsonrpc,
};
pub use facts::{
    ATTESTATION_HEADER, Attestation, BodyDigest, BodyHasher, DigestVerifier, MAX_ATTESTATION_BYTES,
    OTHER_CREDENTIALS, ObservedRequest, RequestBody, RequestFacts, check_body_digest, observe,
    observe_with, routing_path, target_of,
};
#[cfg(feature = "reqwest")]
pub use transport::ReqwestTransport;
pub use transport::{BoxFuture, Transport, TransportError, TransportRequest, TransportResponse};
pub use trust::{TRUST_ROOTS_PEM, TRUST_ROOTS_VERSION};
