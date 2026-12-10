//! Online verification of agent requests against the authority.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, StatusCode};
use serde_json::{Map, Value, json};

use crate::capability::{Capability, DecisionPolicy};
use crate::config::ResourceConfig;
use crate::discovery::{DiscoveryOptions, is_discovery};
use crate::error::{ErrorCategory, PolicyRefusal, ResourceError};
use crate::facts::{RequestBody, RequestFacts, observe_with};
use crate::grammar;
use crate::strict_json;
use crate::transport::{Transport, TransportRequest};

/// The largest authority answer accepted.
pub const MAX_AUTHORITY_RESPONSE_BYTES: usize = 64 * 1024;

const AUTHORIZATION_VERSION: &str = "nebartva.request-authorization.v1";
const AUTHENTICATION_VERSION: &str = "nebartva.request-authentication.v1";
/// The authority's 400 refusals of an opt-in the service's registration does
/// not permit.
const SESSION_ID_NOT_PERMITTED: &str = "session_id_not_permitted";
const SERVICE_IDENTITY_HTTP_ONLY: &str = "service_identity_http_only";
const PRINCIPAL_ON_DENIAL_NOT_PERMITTED: &str = "principal_on_denial_not_permitted";
/// The longest raw session ID, in UTF-8 bytes.
pub const MAX_SESSION_ID_BYTES: usize = 512;

/// The identity the authority verified. Identity comes only from here, never
/// from decoding the attestation.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Principal {
    /// The agent: a registered ID or an issuer ID such as `ilekun.clover-laptop`.
    pub agent_id: String,
    /// The runtime that signed the request.
    pub runtime_id: String,
    /// A keyed session fingerprint, the same one validation callbacks receive.
    pub session_fingerprint: String,
    /// The relay that forwarded a relayed attestation.
    pub relay_id: Option<String>,
    /// The raw session ID (the inbound session for a relayed attestation),
    /// present only with `include_session_id`, which the service's
    /// registration must permit.
    pub session_id: Option<String>,
}

/// A principal that does not follow the contract's grammar.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrincipalInvalid;

/// The agent ID prefix of every Nebartva service identity, for example
/// `service.binder`.
pub const SERVICE_IDENTITY_PREFIX: &str = "service.";

/// Whether `agent_id` names a Nebartva service identity. A service identity
/// calls a service's HTTP API; it is refused on MCP paths.
pub fn is_service_identity_id(agent_id: &str) -> bool {
    agent_id.starts_with(SERVICE_IDENTITY_PREFIX)
}

/// Whether the request's routing path is one of the MCP paths (the
/// discovery paths), where a service identity is refused.
fn on_mcp_path(facts: &RequestFacts, discovery: &DiscoveryOptions) -> bool {
    let routing = facts.routing_path();
    discovery.paths.contains(&routing)
}

impl PrincipalInvalid {
    /// The category name used by the conformance vectors.
    pub const fn category(&self) -> &'static str {
        "principal_invalid"
    }
}

impl std::fmt::Display for PrincipalInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid verified principal")
    }
}

impl std::error::Error for PrincipalInvalid {}

impl Principal {
    /// Validates a `principal` member: exactly `agent_id`, `runtime_id`,
    /// `session_fingerprint`, and optional string `relay_id`. A
    /// `session_id` is invalid; see [`Principal::from_value_with_session_id`].
    pub fn from_value(value: &Value) -> Result<Self, PrincipalInvalid> {
        Self::parse(value, false)
    }

    /// Validates the principal of an answer to a request that set
    /// `include_session_id`: as [`Principal::from_value`], plus a required
    /// `session_id`, a non-empty string of at most 512 UTF-8 bytes.
    pub fn from_value_with_session_id(value: &Value) -> Result<Self, PrincipalInvalid> {
        Self::parse(value, true)
    }

    pub(crate) fn parse(value: &Value, include_session_id: bool) -> Result<Self, PrincipalInvalid> {
        let object = value.as_object().ok_or(PrincipalInvalid)?;
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "agent_id" | "runtime_id" | "session_fingerprint" | "relay_id"
            ) && !(include_session_id && key == "session_id")
        }) {
            return Err(PrincipalInvalid);
        }
        let text = |key: &str| object.get(key).and_then(Value::as_str);
        let agent_id = text("agent_id")
            .filter(|value| grammar::is_agent_id(value))
            .ok_or(PrincipalInvalid)?;
        let runtime_id = text("runtime_id")
            .filter(|value| grammar::is_name(value))
            .ok_or(PrincipalInvalid)?;
        let session_fingerprint = text("session_fingerprint")
            .filter(|value| !value.is_empty())
            .ok_or(PrincipalInvalid)?;
        let relay_id = match object.get("relay_id") {
            None => None,
            Some(Value::String(relay)) => Some(relay.clone()),
            Some(_) => return Err(PrincipalInvalid),
        };
        let session_id = if include_session_id {
            let session = text("session_id")
                .filter(|value| !value.is_empty() && value.len() <= MAX_SESSION_ID_BYTES)
                .ok_or(PrincipalInvalid)?;
            Some(session.to_owned())
        } else {
            None
        };
        Ok(Self {
            agent_id: agent_id.to_owned(),
            runtime_id: runtime_id.to_owned(),
            session_fingerprint: session_fingerprint.to_owned(),
            relay_id,
            session_id,
        })
    }
}

/// The scope of the grant that matched.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum GrantScope {
    /// A grant for the verified session.
    Session,
    /// A grant for the agent, covering every session.
    Agent,
}

impl GrantScope {
    /// The wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Agent => "agent",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "session" => Some(Self::Session),
            "agent" => Some(Self::Agent),
            _ => None,
        }
    }
}

/// Coverage detail, returned with the `response_detail: coverage` opt-in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Coverage {
    /// The scope that covered the ask.
    pub covered_by: GrantScope,
    /// Whether the matching grant is standing.
    pub standing: bool,
    /// Whether an operator override produced the allow.
    pub overridden: bool,
}

/// A verified authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authorization {
    /// The verified principal.
    pub principal: Principal,
    /// The grant that matched.
    pub grant_id: String,
    /// The matching grant's scope.
    pub scope: GrantScope,
    /// The grant's expiry in Unix seconds; `None` is standing access.
    pub expires_at: Option<i64>,
    /// Originating channel provenance, with `include_request_channel`.
    pub request_channel: Option<String>,
    /// Coverage detail, with `response_detail: coverage`.
    pub coverage: Option<Coverage>,
}

/// A verified identity without authorization (grant-free discovery).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authentication {
    /// The verified principal.
    pub principal: Principal,
    /// When the attestation's identity verification expires (Unix seconds).
    pub expires_at: i64,
}

/// The outcome of [`Authorizer::verify`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verified {
    /// `/v1/request-authorize` allowed the request.
    Authorized(Authorization),
    /// `/v1/request-authenticate` verified the identity (discovery).
    Authenticated(Authentication),
}

impl Verified {
    /// The verified principal.
    pub fn principal(&self) -> &Principal {
        match self {
            Self::Authorized(authorization) => &authorization.principal,
            Self::Authenticated(authentication) => &authentication.principal,
        }
    }

    /// The verified agent ID.
    pub fn agent_id(&self) -> &str {
        &self.principal().agent_id
    }

    /// The authorization, when the request was authorized.
    pub fn authorization(&self) -> Option<&Authorization> {
        match self {
            Self::Authorized(authorization) => Some(authorization),
            Self::Authenticated(_) => None,
        }
    }
}

/// Which authority endpoint to use.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Mode {
    /// Discovery requests authenticate, everything else authorizes. An
    /// explicit capability always authorizes.
    #[default]
    Auto,
    /// Always authenticate (identity only); the service authorizes itself.
    Authenticate,
    /// Always authorize; never take the discovery path.
    Authorize,
}

/// Per-call options for [`Authorizer::verify`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VerifyOptions {
    /// The capability to authorize; default `<service_id>.access`. An
    /// explicit capability is always authorized, even for a discovery body.
    pub capability: Option<Capability>,
    /// Local refinements applied after an allow.
    pub policy: DecisionPolicy,
    /// Forced endpoint selection.
    pub mode: Mode,
    /// Discovery classification options.
    pub discovery: DiscoveryOptions,
    /// Ask for and validate `request_channel` provenance.
    pub include_request_channel: bool,
    /// Ask for and validate coverage detail (`response_detail: coverage`).
    pub coverage_detail: bool,
    /// Ask for the raw session ID in the principal (`include_session_id`).
    /// The authority honours it only for a service whose registration sets
    /// `expose_session_id`; otherwise the call fails with 500
    /// `session_id_not_permitted`.
    pub include_session_id: bool,
    /// Ask for the verified principal on a denial too
    /// (`include_principal_on_denial`); it is then
    /// [`ResourceError::principal`]. The authority honours it only for a
    /// relay whose registration sets `expose_principal_on_denial`; otherwise
    /// the call fails with 500 `principal_on_denial_not_permitted`.
    pub include_principal_on_denial: bool,
    /// An attestation that replaces the `Nebartva-Request` header, for a
    /// request that carries one attestation per needed grant.
    pub attestation: Option<String>,
    /// Refuse an `Authorization`, `Cookie`, or `Agent-Session` header
    /// alongside the attestation (401 `headers_invalid`).
    pub reject_other_credentials: bool,
}

impl VerifyOptions {
    /// Default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the capability.
    #[must_use]
    pub fn capability(mut self, capability: Capability) -> Self {
        self.capability = Some(capability);
        self
    }

    /// Sets the decision policy.
    #[must_use]
    pub fn policy(mut self, policy: DecisionPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Sets the mode.
    #[must_use]
    pub fn mode(mut self, mode: Mode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets the discovery options.
    #[must_use]
    pub fn discovery(mut self, discovery: DiscoveryOptions) -> Self {
        self.discovery = discovery;
        self
    }

    /// Opts into `request_channel`.
    #[must_use]
    pub fn include_request_channel(mut self) -> Self {
        self.include_request_channel = true;
        self
    }

    /// Opts into coverage detail.
    #[must_use]
    pub fn coverage_detail(mut self) -> Self {
        self.coverage_detail = true;
        self
    }

    /// Opts into the raw session ID (`include_session_id`).
    #[must_use]
    pub fn include_session_id(mut self) -> Self {
        self.include_session_id = true;
        self
    }

    /// Opts into the principal on denials (`include_principal_on_denial`).
    #[must_use]
    pub fn include_principal_on_denial(mut self) -> Self {
        self.include_principal_on_denial = true;
        self
    }

    /// Sets an explicit attestation.
    #[must_use]
    pub fn attestation(mut self, attestation: impl Into<String>) -> Self {
        self.attestation = Some(attestation.into());
        self
    }

    /// Refuses other credentials alongside the attestation.
    #[must_use]
    pub fn reject_other_credentials(mut self) -> Self {
        self.reject_other_credentials = true;
        self
    }

    fn observe(
        &self,
        facts: &RequestFacts,
    ) -> Result<(crate::facts::Attestation, crate::facts::ObservedRequest), ResourceError> {
        observe_with(
            facts,
            self.attestation.as_deref(),
            self.reject_other_credentials,
        )
    }
}

/// The authority's view of one grant this service owns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantStatus {
    /// The grant ID.
    pub grant_id: String,
    /// Whether the grant is active.
    pub active: bool,
    /// Expiry in Unix seconds; `None` is standing.
    pub expires_at: Option<i64>,
    /// Revocation time in Unix seconds.
    pub revoked_at: Option<i64>,
}

impl GrantStatus {
    /// Fail-closed liveness: active, never revoked, and not past expiry at
    /// `now_unix` even if the answer is slightly stale.
    pub fn is_active_at(&self, now_unix: i64) -> bool {
        self.active && self.revoked_at.is_none() && self.expires_at.is_none_or(|at| at > now_unix)
    }
}

type Clock = Arc<dyn Fn() -> Option<i64> + Send + Sync>;

fn system_clock() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
}

/// Verifies agent requests online. It holds no per-request state and makes
/// no retries: each attestation is single-use. Share it behind an `Arc`.
#[derive(Clone)]
pub struct Authorizer {
    config: Arc<ResourceConfig>,
    transport: Arc<dyn Transport>,
    clock: Clock,
    default_capability: Capability,
}

impl std::fmt::Debug for Authorizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authorizer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Authorizer {
    /// An authorizer over the default reqwest transport, which also trusts
    /// the configuration's `ca_file` roots.
    #[cfg(feature = "reqwest")]
    pub fn new(config: ResourceConfig) -> Result<Self, crate::transport::TransportError> {
        let transport = match config.ca_pem() {
            None => crate::transport::ReqwestTransport::new(config.timeout())?,
            Some(pem) => crate::transport::ReqwestTransport::with_root_certificates(
                config.timeout(),
                pem.as_bytes(),
            )?,
        };
        Ok(Self::with_transport(config, Arc::new(transport)))
    }

    /// An authorizer over a custom transport.
    pub fn with_transport(config: ResourceConfig, transport: Arc<dyn Transport>) -> Self {
        Self {
            default_capability: Capability::access(config.service_id()),
            config: Arc::new(config),
            transport,
            clock: Arc::new(system_clock),
        }
    }

    /// Replaces `<service_id>.access` as the capability authorized when a
    /// call names none. Unlike a per-call capability it does not disable
    /// discovery. An invalid capability is a usage error (`internal_error`).
    pub fn with_default_capability(
        mut self,
        capability: Capability,
    ) -> Result<Self, ResourceError> {
        check_capability(&capability)?;
        self.default_capability = capability;
        Ok(self)
    }

    /// Replaces the clock (Unix seconds; `None` is a clock failure, which
    /// denies). For tests.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> Option<i64> + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// The configuration.
    pub fn config(&self) -> &ResourceConfig {
        &self.config
    }

    /// Observes, classifies, calls the authority, validates its answer,
    /// applies the decision policy, and returns the verified principal.
    pub async fn verify(
        &self,
        facts: &RequestFacts,
        options: &VerifyOptions,
    ) -> Result<Verified, ResourceError> {
        let authenticate = match options.mode {
            Mode::Authenticate => true,
            Mode::Authorize => false,
            Mode::Auto => {
                options.capability.is_none()
                    && match facts.body() {
                        RequestBody::Bytes(body) => is_discovery(
                            facts.method(),
                            &facts.routing_path(),
                            body,
                            &options.discovery,
                        ),
                        RequestBody::Digest(_) => false,
                    }
            }
        };
        if authenticate {
            let on_mcp = on_mcp_path(facts, &options.discovery);
            self.authenticate_on(facts, options, on_mcp)
                .await
                .map(Verified::Authenticated)
        } else {
            let on_mcp = on_mcp_path(facts, &options.discovery);
            self.authorize_on(facts, options, on_mcp)
                .await
                .map(Verified::Authorized)
        }
    }

    /// Authorizes the request against `options.capability` (default
    /// `<service_id>.access`). Never takes the discovery path; `mode` and
    /// `discovery` are ignored. A service identity on a default MCP path is
    /// 403 `service_identity_http_only`.
    pub async fn authorize(
        &self,
        facts: &RequestFacts,
        options: &VerifyOptions,
    ) -> Result<Authorization, ResourceError> {
        let on_mcp = on_mcp_path(facts, &DiscoveryOptions::default());
        self.authorize_on(facts, options, on_mcp).await
    }

    async fn authorize_on(
        &self,
        facts: &RequestFacts,
        options: &VerifyOptions,
        on_mcp: bool,
    ) -> Result<Authorization, ResourceError> {
        let (attestation, observed) = options.observe(facts)?;
        let capability = options
            .capability
            .clone()
            .unwrap_or_else(|| self.default_capability.clone());
        check_capability(&capability)?;
        check_policy(&options.policy)?;
        let mut body = Map::new();
        body.insert("version".into(), json!(AUTHORIZATION_VERSION));
        body.insert("request_attestation".into(), json!(attestation.expose()));
        body.insert("observed_request".into(), observed.to_value());
        body.insert("capability".into(), capability.wire());
        body.insert(
            "operation".into(),
            match &observed.idempotency_key {
                Some(key) => json!({ "operation_id": key }),
                None => json!({}),
            },
        );
        body.insert("include_principal".into(), json!(true));
        if options.include_request_channel {
            body.insert("include_request_channel".into(), json!(true));
        }
        if options.coverage_detail {
            body.insert("response_detail".into(), json!("coverage"));
        }
        let mut refusals = Vec::new();
        if options.include_session_id {
            body.insert("include_session_id".into(), json!(true));
            refusals.push(SESSION_ID_NOT_PERMITTED);
            refusals.push(SERVICE_IDENTITY_HTTP_ONLY);
        }
        if options.include_principal_on_denial {
            body.insert("include_principal_on_denial".into(), json!(true));
            refusals.push(PRINCIPAL_ON_DENIAL_NOT_PERMITTED);
        }
        let answer = self
            .call(
                Method::POST,
                "/v1/request-authorize",
                Some(Value::Object(body)),
                AUTHORIZATION_VERSION,
                &refusals,
            )
            .await?;
        let now = self.now()?;
        let decision = authorization_decision(&answer, now, options).ok_or_else(unavailable)?;
        let authorization = match decision {
            Decision::Allow(authorization) => authorization,
            Decision::Deny(reason, principal) => {
                return Err(ResourceError::grant_required(
                    self.config.service_id(),
                    capability,
                    reason,
                    None,
                )
                .with_principal(principal));
            }
            Decision::Replayed => return Err(ErrorCategory::ReplayDetected.into()),
        };
        // Refused before any decision policy: no policy makes MCP right.
        if on_mcp && is_service_identity_id(&authorization.principal.agent_id) {
            return Err(ErrorCategory::ServiceIdentityHttpOnly.into());
        }
        if let Some(refusal) = refusal(&options.policy, &authorization, now) {
            return Err(ResourceError::grant_required(
                self.config.service_id(),
                capability,
                None,
                Some(refusal),
            ));
        }
        Ok(authorization)
    }

    /// Verifies only the identity (`/v1/request-authenticate`).
    pub async fn authenticate(
        &self,
        facts: &RequestFacts,
    ) -> Result<Authentication, ResourceError> {
        self.authenticate_with(facts, &VerifyOptions::default())
            .await
    }

    /// Verifies only the identity (`/v1/request-authenticate`). Of the
    /// options, only `include_session_id` applies. A service identity on a
    /// default MCP path is 403 `service_identity_http_only`.
    pub async fn authenticate_with(
        &self,
        facts: &RequestFacts,
        options: &VerifyOptions,
    ) -> Result<Authentication, ResourceError> {
        let on_mcp = on_mcp_path(facts, &DiscoveryOptions::default());
        self.authenticate_on(facts, options, on_mcp).await
    }

    async fn authenticate_on(
        &self,
        facts: &RequestFacts,
        options: &VerifyOptions,
        on_mcp: bool,
    ) -> Result<Authentication, ResourceError> {
        let (attestation, observed) = options.observe(facts)?;
        let mut body = json!({
            "version": AUTHENTICATION_VERSION,
            "request_attestation": attestation.expose(),
            "observed_request": observed.to_value(),
            "include_principal": true,
        });
        if options.include_session_id {
            body["include_session_id"] = json!(true);
        }
        let answer = self
            .call(
                Method::POST,
                "/v1/request-authenticate",
                Some(body),
                AUTHENTICATION_VERSION,
                if options.include_session_id {
                    &[SESSION_ID_NOT_PERMITTED, SERVICE_IDENTITY_HTTP_ONLY]
                } else {
                    &[]
                },
            )
            .await?;
        let now = self.now()?;
        match authentication_decision(&answer, now, options.include_session_id)
            .ok_or_else(unavailable)?
        {
            AuthenticationOutcome::Authenticated(authentication) => {
                if on_mcp && is_service_identity_id(&authentication.principal.agent_id) {
                    return Err(ErrorCategory::ServiceIdentityHttpOnly.into());
                }
                Ok(authentication)
            }
            AuthenticationOutcome::Refused => {
                Err(ResourceError::new(ErrorCategory::IdentityInvalid)
                    .with_reason(reason_of(&answer)))
            }
            AuthenticationOutcome::Replayed => Err(ErrorCategory::ReplayDetected.into()),
        }
    }

    /// Reads the status of a grant this service owns
    /// (`GET /v1/grants/{grant_id}`, the ID percent-encoded). A grant the
    /// authority does not know is a 404 `grant_not_found`, which callers
    /// must treat as inactive.
    pub async fn grant_status(&self, grant_id: &str) -> Result<GrantStatus, ResourceError> {
        if grant_id.is_empty() {
            return Err(ErrorCategory::GrantNotFound.into());
        }
        let request = TransportRequest {
            method: Method::GET,
            url: self
                .config
                .endpoint(&format!("/v1/grants/{}", percent_encode(grant_id))),
            bearer: self.config.service_token().clone(),
            body: None,
            max_response_bytes: MAX_AUTHORITY_RESPONSE_BYTES,
        };
        let response = tokio::time::timeout(self.config.timeout(), self.transport.send(request))
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?;
        if response.status == StatusCode::NOT_FOUND {
            return Err(ErrorCategory::GrantNotFound.into());
        }
        if response.status != StatusCode::OK || response.body.len() > MAX_AUTHORITY_RESPONSE_BYTES {
            return Err(unavailable());
        }
        let value = strict_json::from_slice(&response.body).ok_or_else(unavailable)?;
        grant_status(&value, grant_id).ok_or_else(unavailable)
    }

    fn now(&self) -> Result<i64, ResourceError> {
        (self.clock)().ok_or_else(unavailable)
    }

    /// One authority call. With `refusal_version`, a 400 answer that is that
    /// endpoint's `session_id_not_permitted` refusal is
    /// `session_id_not_permitted` (500); every other non-200 answer is
    /// `authority_unavailable`.
    async fn call(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<Value>,
        version: &str,
        refusals: &[&str],
    ) -> Result<Value, ResourceError> {
        let body = body
            .map(|value| serde_json::to_vec(&value).map(Bytes::from))
            .transpose()
            .map_err(|_| unavailable())?;
        let request = TransportRequest {
            method,
            url: self.config.endpoint(endpoint),
            bearer: self.config.service_token().clone(),
            body,
            max_response_bytes: MAX_AUTHORITY_RESPONSE_BYTES,
        };
        let response = tokio::time::timeout(self.config.timeout(), self.transport.send(request))
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?;
        let refused = !refusals.is_empty() && response.status == StatusCode::BAD_REQUEST;
        if (response.status != StatusCode::OK && !refused)
            || response.body.len() > MAX_AUTHORITY_RESPONSE_BYTES
        {
            return Err(unavailable());
        }
        let answer = strict_json::from_slice(&response.body).ok_or_else(unavailable)?;
        if !refused {
            return Ok(answer);
        }
        Err(match refusal_reason(&answer, version, refusals) {
            Some(SESSION_ID_NOT_PERMITTED) => ErrorCategory::SessionIdNotPermitted.into(),
            Some(PRINCIPAL_ON_DENIAL_NOT_PERMITTED) => {
                ErrorCategory::PrincipalOnDenialNotPermitted.into()
            }
            // The authority verified a service identity that asked for a
            // session ID it cannot have: the same answer the crate gives
            // locally for a service identity on an MCP path.
            Some(SERVICE_IDENTITY_HTTP_ONLY) => ErrorCategory::ServiceIdentityHttpOnly.into(),
            _ => unavailable(),
        })
    }
}

/// The refused opt-in, when `answer` is the authority's refusal of one of
/// `refusals` in the shape of the endpoint whose version is `version`.
fn refusal_reason<'a>(answer: &Value, version: &str, refusals: &[&'a str]) -> Option<&'a str> {
    let object = answer.as_object()?;
    let decision = object
        .get("allowed")
        .or_else(|| object.get("authenticated"));
    if object.get("version").and_then(Value::as_str) != Some(version)
        || decision != Some(&Value::Bool(false))
        || object.contains_key("principal")
    {
        return None;
    }
    let reason = object.get("reason").and_then(Value::as_str)?;
    refusals.iter().copied().find(|refusal| *refusal == reason)
}

fn unavailable() -> ResourceError {
    ResourceError::new(ErrorCategory::AuthorityUnavailable)
}

enum Decision {
    Allow(Authorization),
    Deny(Option<String>, Option<Principal>),
    /// A valid allow marked `retry`: an exact replay of a used attestation.
    Replayed,
}

fn is_integer(value: &Value) -> bool {
    value.as_i64().is_some()
}

/// Validates a `/v1/request-authorize` answer. `None` is an invalid answer.
fn authorization_decision(answer: &Value, now: i64, options: &VerifyOptions) -> Option<Decision> {
    let object = answer.as_object()?;
    if object.get("version")?.as_str()? != AUTHORIZATION_VERSION {
        return None;
    }
    let allowed = object.get("allowed")?.as_bool()?;
    let retry = object.get("retry")?.as_bool()?;
    let expires_at = match object.get("expires_at")? {
        Value::Null => None,
        value if is_integer(value) => value.as_i64(),
        _ => return None,
    };
    if !allowed {
        let principal = match object.get("principal") {
            None => None,
            Some(value) if options.include_principal_on_denial => {
                Some(Principal::parse(value, options.include_session_id).ok()?)
            }
            Some(_) => return None,
        };
        let reason = object
            .get("reason")
            .and_then(Value::as_str)
            .filter(|reason| grammar::is_reason(reason))
            .map(str::to_owned);
        return Some(Decision::Deny(reason, principal));
    }
    let grant_id = object.get("grant_id")?.as_str()?;
    let scope = GrantScope::parse(object.get("scope")?.as_str()?)?;
    let reason_present = match object.get("reason") {
        None | Some(Value::Null) => false,
        Some(Value::String(reason)) => !reason.is_empty(),
        Some(_) => true,
    };
    if grant_id.is_empty() || reason_present || expires_at.is_some_and(|at| at <= now) {
        return None;
    }
    let principal = Principal::parse(object.get("principal")?, options.include_session_id).ok()?;
    let request_channel = if options.include_request_channel {
        match object.get("request_channel") {
            None | Some(Value::Null) => None,
            Some(Value::String(channel)) if grammar::is_request_channel(channel) => {
                Some(channel.clone())
            }
            Some(_) => return None,
        }
    } else {
        None
    };
    let coverage = if options.coverage_detail {
        coverage(object)?
    } else {
        None
    };
    if retry {
        // The authority repeats its recorded allow for an exact replay; a
        // fresh attestation is needed.
        return Some(Decision::Replayed);
    }
    Some(Decision::Allow(Authorization {
        principal,
        grant_id: grant_id.to_owned(),
        scope,
        expires_at,
        request_channel,
        coverage,
    }))
}

/// Reads opted-in coverage detail. Absent detail (an authority that predates
/// it) is `Some(None)`; present but malformed detail is `None` (invalid).
fn coverage(object: &Map<String, Value>) -> Option<Option<Coverage>> {
    // All three members or none; a null member counts as absent.
    let member = |key: &str| object.get(key).filter(|value| !value.is_null());
    match (
        member("covered_by"),
        member("standing"),
        member("overridden"),
    ) {
        (None, None, None) => Some(None),
        (Some(covered_by), Some(standing), Some(overridden)) => Some(Some(Coverage {
            covered_by: GrantScope::parse(covered_by.as_str()?)?,
            standing: standing.as_bool()?,
            overridden: overridden.as_bool()?,
        })),
        _ => None,
    }
}

/// The authority's reason when it is a short code; anything else is dropped.
fn reason_of(answer: &Value) -> Option<String> {
    answer
        .get("reason")
        .and_then(Value::as_str)
        .filter(|reason| grammar::is_reason(reason))
        .map(str::to_owned)
}

/// A capability type is 1 to 128 bytes; anything else is a usage error.
fn check_capability(capability: &Capability) -> Result<(), ResourceError> {
    if (1..=128).contains(&capability.capability_type().len()) {
        Ok(())
    } else {
        Err(ErrorCategory::InternalError.into())
    }
}

/// `max_remaining_ttl_seconds` is at least 1 when set; anything else is a
/// usage error.
fn check_policy(policy: &DecisionPolicy) -> Result<(), ResourceError> {
    match policy.max_remaining_ttl_seconds {
        Some(seconds) if seconds < 1 => Err(ErrorCategory::InternalError.into()),
        _ => Ok(()),
    }
}

/// A valid `/v1/request-authenticate` answer.
enum AuthenticationOutcome {
    Authenticated(Authentication),
    /// `authenticated: false`.
    Refused,
    /// A valid authentication marked `retry`: an exact replay.
    Replayed,
}

/// Validates a `/v1/request-authenticate` answer. `None` is an invalid answer.
fn authentication_decision(
    answer: &Value,
    now: i64,
    include_session_id: bool,
) -> Option<AuthenticationOutcome> {
    let object = answer.as_object()?;
    if object.get("version")?.as_str()? != AUTHENTICATION_VERSION {
        return None;
    }
    let authenticated = object.get("authenticated")?.as_bool()?;
    let retry = object.get("retry")?.as_bool()?;
    if !authenticated {
        // The authority's answer to an attestation already used.
        if object.get("reason").and_then(Value::as_str) == Some("replay_detected") {
            return Some(AuthenticationOutcome::Replayed);
        }
        return Some(AuthenticationOutcome::Refused);
    }
    let agent_id = object.get("agent_id")?.as_str()?;
    let expires_at = object.get("expires_at").filter(|value| is_integer(value))?;
    let expires_at = expires_at.as_i64()?;
    let reason_present = match object.get("reason") {
        None | Some(Value::Null) => false,
        Some(Value::String(reason)) => !reason.is_empty(),
        Some(_) => true,
    };
    if !grammar::is_agent_id(agent_id) || expires_at <= now || reason_present {
        return None;
    }
    let principal = Principal::parse(object.get("principal")?, include_session_id).ok()?;
    if principal.agent_id != agent_id {
        return None;
    }
    if retry {
        return Some(AuthenticationOutcome::Replayed);
    }
    Some(AuthenticationOutcome::Authenticated(Authentication {
        principal,
        expires_at,
    }))
}

fn refusal(
    policy: &DecisionPolicy,
    authorization: &Authorization,
    now: i64,
) -> Option<PolicyRefusal> {
    if policy.require_session_scope && authorization.scope != GrantScope::Session {
        return Some(PolicyRefusal::SessionScopeRequired);
    }
    if policy.refuse_standing && authorization.expires_at.is_none() {
        return Some(PolicyRefusal::StandingRefused);
    }
    if let Some(maximum) = policy.max_remaining_ttl_seconds {
        match authorization.expires_at {
            Some(at) if at.saturating_sub(now) <= maximum => {}
            _ => return Some(PolicyRefusal::RemainingTtlExceeded),
        }
    }
    None
}

/// Percent-encodes everything but RFC 3986 unreserved characters.
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Validates a grant status answer; unknown members are ignored.
fn grant_status(value: &Value, expected: &str) -> Option<GrantStatus> {
    let object = value.as_object()?;
    let optional_time = |key: &str| -> Option<Option<i64>> {
        match object.get(key)? {
            Value::Null => Some(None),
            value => value.as_i64().filter(|at| *at > 0).map(Some),
        }
    };
    let status = GrantStatus {
        grant_id: object.get("grant_id")?.as_str()?.to_owned(),
        active: object.get("active")?.as_bool()?,
        expires_at: optional_time("expires_at")?,
        revoked_at: optional_time("revoked_at")?,
    };
    (status.grant_id == expected && !(status.active && status.revoked_at.is_some()))
        .then_some(status)
}
