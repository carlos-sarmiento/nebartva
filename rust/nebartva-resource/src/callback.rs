//! Grant callbacks: credential check, validation answers, and revocations.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use http::{HeaderMap, Method, StatusCode};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::authorizer::GrantScope;
use crate::config::ResourceConfig;
use crate::error::{ErrorCategory, ResourceError};
use crate::grammar;
use crate::strict_json;
use crate::transport::BoxFuture;

/// The validation callback path.
pub const VALIDATE_PATH: &str = "/.well-known/nebartva/validate";
/// The revocation callback path.
pub const REVOCATIONS_PATH: &str = "/.well-known/nebartva/revocations";
/// The largest validation callback body.
pub const MAX_VALIDATION_BODY_BYTES: usize = 64 * 1024;
/// The largest revocation callback body.
pub const MAX_REVOCATION_BODY_BYTES: usize = 16 * 1024;
/// The largest finite grant TTL the authority accepts (one year).
pub const MAX_FINITE_TTL_SECONDS: i64 = 31_536_000;
/// The most approval options the authority accepts.
pub const MAX_APPROVAL_OPTIONS: usize = 8;

/// Checks a callback's `Authorization` header: exactly one, equal to
/// `Bearer <validation_token>`, compared in constant time over SHA-256
/// digests. Anything else, including the service token, is a 401
/// `callback_unauthorized`.
pub fn check_callback(config: &ResourceConfig, headers: &HeaderMap) -> Result<(), ResourceError> {
    let unauthorized = || ResourceError::new(ErrorCategory::CallbackUnauthorized);
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let supplied = values.next().ok_or_else(unauthorized)?;
    if values.next().is_some() {
        return Err(unauthorized());
    }
    let expected = format!("Bearer {}", config.validation_token().expose());
    let supplied = Sha256::digest(supplied.as_bytes());
    let expected = Sha256::digest(expected.as_bytes());
    let difference = supplied
        .iter()
        .zip(expected.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if std::hint::black_box(difference) == 0 {
        Ok(())
    } else {
        Err(unauthorized())
    }
}

/// A grant option: scope, standing, and a TTL for finite grants.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct GrantOption {
    /// The grant scope.
    pub scope: GrantScope,
    /// Whether the grant is standing.
    pub standing: bool,
    /// The TTL of a finite grant.
    pub ttl_seconds: Option<i64>,
}

impl GrantOption {
    /// A standing agent grant.
    pub const fn standing_agent() -> Self {
        Self {
            scope: GrantScope::Agent,
            standing: true,
            ttl_seconds: None,
        }
    }

    /// A finite grant at `scope` lasting `ttl_seconds`.
    pub const fn finite(scope: GrantScope, ttl_seconds: i64) -> Self {
        Self {
            scope,
            standing: false,
            ttl_seconds: Some(ttl_seconds),
        }
    }

    /// Whether the authority accepts this option: standing only at agent
    /// scope and without a TTL; finite with a TTL from 1 to one year.
    pub fn is_valid(&self) -> bool {
        if self.standing {
            self.scope == GrantScope::Agent && self.ttl_seconds.is_none()
        } else {
            self.ttl_seconds
                .is_some_and(|ttl| (1..=MAX_FINITE_TTL_SECONDS).contains(&ttl))
        }
    }

    /// The option as wire JSON (`scope`, `standing`, `ttl_seconds`).
    pub fn to_value(self) -> Value {
        let mut value = Map::new();
        value.insert("scope".into(), json!(self.scope.as_str()));
        value.insert("standing".into(), json!(self.standing));
        if let Some(ttl) = self.ttl_seconds {
            value.insert("ttl_seconds".into(), json!(ttl));
        }
        Value::Object(value)
    }

    /// Decodes an option strictly: only `scope`, `standing`, and an integer
    /// `ttl_seconds`. Validity is checked separately ([`GrantOption::is_valid`]).
    pub fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "scope" | "standing" | "ttl_seconds"))
        {
            return None;
        }
        let ttl_seconds = match object.get("ttl_seconds") {
            None => None,
            Some(value) => Some(value.as_i64()?),
        };
        Some(Self {
            scope: GrantScope::parse(object.get("scope")?.as_str()?)?,
            standing: object.get("standing")?.as_bool()?,
            ttl_seconds,
        })
    }
}

/// An approval option offered to the operator besides the requested one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalOption {
    /// A 1 to 80 byte label.
    pub label: String,
    /// The option.
    pub option: GrantOption,
}

impl ApprovalOption {
    /// An option labelled `label`.
    pub fn new(label: impl Into<String>, option: GrantOption) -> Self {
        Self {
            label: label.into(),
            option,
        }
    }
}

/// A validation callback request, decoded strictly: exactly `agent_id`,
/// `session_fingerprint`, `type`, `payload`, and `requested`.
#[derive(Clone, Debug, PartialEq)]
pub struct ValidationRequest {
    /// The requesting agent.
    pub agent_id: String,
    /// The requesting session's fingerprint.
    pub session_fingerprint: String,
    /// The requested capability type.
    pub capability_type: String,
    /// The requested payload.
    pub payload: Value,
    /// The requested option.
    pub requested: GrantOption,
}

impl ValidationRequest {
    /// Decodes a callback body strictly: one JSON object without duplicate
    /// members, exactly the five members, a valid agent ID, a non-empty
    /// fingerprint and type, and a valid requested option (see
    /// [`GrantOption::is_valid`]). `None` is answered with
    /// `{"valid": false, "rejection_code": "request_invalid"}`.
    pub fn decode(body: &[u8]) -> Option<Self> {
        let Value::Object(mut object) = strict_json::from_slice(body)? else {
            return None;
        };
        if object.len() != 5 {
            return None;
        }
        let Some(Value::String(agent_id)) = object.remove("agent_id") else {
            return None;
        };
        let Some(Value::String(session_fingerprint)) = object.remove("session_fingerprint") else {
            return None;
        };
        let Some(Value::String(capability_type)) = object.remove("type") else {
            return None;
        };
        let payload = object.remove("payload")?;
        let requested = GrantOption::from_value(&object.remove("requested")?)?;
        if !grammar::is_agent_id(&agent_id)
            || session_fingerprint.is_empty()
            || capability_type.is_empty()
            || !requested.is_valid()
        {
            return None;
        }
        Some(Self {
            agent_id,
            session_fingerprint,
            capability_type,
            payload,
            requested,
        })
    }
}

/// The display text the operator sees.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Display {
    /// 1 to 160 bytes.
    pub title: String,
    /// 1 to 1000 bytes.
    pub summary: String,
}

/// An accepted request.
#[derive(Clone, Debug, PartialEq)]
pub struct Accept {
    /// 1 to 128 bytes.
    pub canonical_type: String,
    /// The canonical payload.
    pub canonical_payload: Value,
    /// The display text.
    pub display: Display,
    /// At most 8 options, each different from the requested one and each other.
    pub approval_options: Vec<ApprovalOption>,
    /// Optional extra data for the approval surface.
    pub additional_data: Option<Value>,
}

impl Accept {
    /// An acceptance without approval options or additional data.
    pub fn new(
        canonical_type: impl Into<String>,
        canonical_payload: Value,
        title: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            canonical_type: canonical_type.into(),
            canonical_payload,
            display: Display {
                title: title.into(),
                summary: summary.into(),
            },
            approval_options: Vec::new(),
            additional_data: None,
        }
    }

    /// Adds approval options.
    #[must_use]
    pub fn approval_options(mut self, options: Vec<ApprovalOption>) -> Self {
        self.approval_options = options;
        self
    }

    /// Sets additional data.
    #[must_use]
    pub fn additional_data(mut self, data: Value) -> Self {
        self.additional_data = Some(data);
        self
    }
}

/// The rejection codes the authority understands.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RejectionCode {
    /// The request is malformed for this service.
    RequestInvalid,
    /// The requested scope is not offered.
    ScopeUnsupported,
    /// Standing access is not offered.
    StandingUnsupported,
    /// The type or payload is not a valid capability.
    CapabilityInvalid,
    /// The TTL is out of range; carries `max_ttl_seconds`.
    TtlOutOfRange,
}

impl RejectionCode {
    /// The wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequestInvalid => "request_invalid",
            Self::ScopeUnsupported => "scope_unsupported",
            Self::StandingUnsupported => "standing_unsupported",
            Self::CapabilityInvalid => "capability_invalid",
            Self::TtlOutOfRange => "ttl_out_of_range",
        }
    }

    /// Parses a wire name.
    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::RequestInvalid,
            Self::ScopeUnsupported,
            Self::StandingUnsupported,
            Self::CapabilityInvalid,
            Self::TtlOutOfRange,
        ]
        .into_iter()
        .find(|code| code.as_str() == value)
    }
}

/// A rejection: bare, or with a code; `ttl_out_of_range` requires
/// `max_ttl_seconds` and no other code may carry it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Reject {
    /// The rejection code.
    pub code: Option<RejectionCode>,
    /// The longest TTL that would be accepted.
    pub max_ttl_seconds: Option<i64>,
}

/// A validation policy's result.
#[derive(Clone, Debug, PartialEq)]
pub enum ValidationResult {
    /// Accept, with the canonical capability and display text.
    Accept(Accept),
    /// Reject.
    Reject(Reject),
    /// The policy could not decide (for example, live state unavailable).
    /// The handler answers 503 `validation_unavailable`.
    Unavailable,
}

impl ValidationResult {
    /// A bare `{"valid": false}`.
    pub const fn reject() -> Self {
        Self::Reject(Reject {
            code: None,
            max_ttl_seconds: None,
        })
    }

    /// A rejection with `code` (not `ttl_out_of_range`; see
    /// [`ValidationResult::ttl_out_of_range`]).
    pub const fn reject_with(code: RejectionCode) -> Self {
        Self::Reject(Reject {
            code: Some(code),
            max_ttl_seconds: None,
        })
    }

    /// A `ttl_out_of_range` rejection with the longest acceptable TTL.
    pub const fn ttl_out_of_range(max_ttl_seconds: i64) -> Self {
        Self::Reject(Reject {
            code: Some(RejectionCode::TtlOutOfRange),
            max_ttl_seconds: Some(max_ttl_seconds),
        })
    }
}

fn within(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max
}

/// Builds the wire answer for `requested` from a policy result, refusing
/// (500 `validation_response_invalid`) anything the authority would reject,
/// so a policy bug surfaces at the service instead of as
/// `validation_invalid` at approval time. [`ValidationResult::Unavailable`]
/// is 503 `validation_unavailable`.
pub fn build_validation_answer(
    requested: &GrantOption,
    result: &ValidationResult,
) -> Result<Value, ResourceError> {
    let invalid = || ResourceError::new(ErrorCategory::ValidationResponseInvalid);
    match result {
        ValidationResult::Unavailable => Err(ErrorCategory::ValidationUnavailable.into()),
        ValidationResult::Reject(reject) => {
            let mut answer = Map::new();
            answer.insert("valid".into(), json!(false));
            match (reject.code, reject.max_ttl_seconds) {
                (None, None) => {}
                (Some(RejectionCode::TtlOutOfRange), Some(max))
                    if (1..=MAX_FINITE_TTL_SECONDS).contains(&max) =>
                {
                    answer.insert("rejection_code".into(), json!("ttl_out_of_range"));
                    answer.insert("max_ttl_seconds".into(), json!(max));
                }
                (Some(code), None) if code != RejectionCode::TtlOutOfRange => {
                    answer.insert("rejection_code".into(), json!(code.as_str()));
                }
                _ => return Err(invalid()),
            }
            Ok(Value::Object(answer))
        }
        ValidationResult::Accept(accept) => {
            if !within(&accept.canonical_type, 128)
                || !within(&accept.display.title, 160)
                || !within(&accept.display.summary, 1000)
                || accept.approval_options.len() > MAX_APPROVAL_OPTIONS
            {
                return Err(invalid());
            }
            let mut seen = vec![*requested];
            let mut options = Vec::with_capacity(accept.approval_options.len());
            for option in &accept.approval_options {
                if !within(&option.label, 80)
                    || !option.option.is_valid()
                    || seen.contains(&option.option)
                {
                    return Err(invalid());
                }
                seen.push(option.option);
                let mut value = option.option.to_value();
                if let Value::Object(object) = &mut value {
                    object.insert("label".into(), json!(option.label));
                }
                options.push(value);
            }
            let mut answer = Map::new();
            answer.insert("valid".into(), json!(true));
            answer.insert("canonical_type".into(), json!(accept.canonical_type));
            answer.insert("canonical_payload".into(), accept.canonical_payload.clone());
            answer.insert("requested_option".into(), requested.to_value());
            answer.insert("approval_options".into(), Value::Array(options));
            answer.insert(
                "display".into(),
                json!({"title": accept.display.title, "summary": accept.display.summary}),
            );
            if let Some(data) = accept
                .additional_data
                .as_ref()
                .filter(|data| !data.is_null())
            {
                answer.insert("additional_data".into(), data.clone());
            }
            Ok(Value::Object(answer))
        }
    }
}

/// Decides validation callbacks. Implemented for the built-in policies,
/// for any `Fn(&ValidationRequest) -> ValidationResult`, and for async
/// policies through [`async_policy`].
pub trait ValidationPolicy: Send + Sync {
    /// Decides one request.
    fn validate<'a>(&'a self, request: &'a ValidationRequest) -> BoxFuture<'a, ValidationResult>;
}

impl<F> ValidationPolicy for F
where
    F: Fn(&ValidationRequest) -> ValidationResult + Send + Sync,
{
    fn validate<'a>(&'a self, request: &'a ValidationRequest) -> BoxFuture<'a, ValidationResult> {
        let result = self(request);
        Box::pin(async move { result })
    }
}

/// An async validation policy, for policies that consult live state.
pub struct AsyncPolicy<F>(F);

/// Wraps an async closure as a [`ValidationPolicy`]. The closure receives
/// an owned copy of the request.
pub fn async_policy<F, Fut>(policy: F) -> AsyncPolicy<F>
where
    F: Fn(ValidationRequest) -> Fut + Send + Sync,
    Fut: Future<Output = ValidationResult> + Send + 'static,
{
    AsyncPolicy(policy)
}

impl<F, Fut> ValidationPolicy for AsyncPolicy<F>
where
    F: Fn(ValidationRequest) -> Fut + Send + Sync,
    Fut: Future<Output = ValidationResult> + Send + 'static,
{
    fn validate<'a>(&'a self, request: &'a ValidationRequest) -> BoxFuture<'a, ValidationResult> {
        Box::pin((self.0)(request.clone()))
    }
}

/// An invalid grant table, grant policy, or standing-access policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantPolicyError(String);

impl GrantPolicyError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl std::fmt::Display for GrantPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid grant policy: {}", self.0)
    }
}

impl std::error::Error for GrantPolicyError {}

/// The standard standing-access policy: the request must be
/// `<service_id>.access` with payload `{"resource": <service_id>}` and
/// `requested == {scope: agent, standing: true}`. The answer has no approval
/// options and the title `<service_id> access` unless one is set.
///
/// It rejects with codes: `capability_invalid` for another type or payload,
/// `scope_unsupported` for a session-scope request, and `request_invalid`
/// for a finite agent request. A body that fails the strict decode gets
/// `request_invalid` before any policy runs.
#[derive(Clone)]
pub struct StandingAccessPolicy(GrantTablePolicy, String);

/// The standard standing-access policy for `service_id`. An invalid service
/// ID or an empty summary is an error.
pub fn standing_access_policy(
    service_id: impl Into<String>,
    summary: impl Into<String>,
) -> Result<StandingAccessPolicy, GrantPolicyError> {
    standing_access(service_id.into(), summary.into(), String::new())
}

fn standing_access(
    service_id: String,
    summary: String,
    title: String,
) -> Result<StandingAccessPolicy, GrantPolicyError> {
    if !grammar::is_name(&service_id) {
        return Err(GrantPolicyError::new(
            "the service ID must match [a-z0-9][a-z0-9_-]{0,63}",
        ));
    }
    if summary.is_empty() {
        return Err(GrantPolicyError::new(
            "the standing-access summary is required",
        ));
    }
    let title = if title.is_empty() {
        format!("{service_id} access")
    } else {
        title
    };
    let table = grant_table_policy([(
        format!("{service_id}.access"),
        GrantPolicy::new(
            Canonicalizer::Exact(json!({ "resource": service_id })),
            title,
            summary.clone(),
        )
        .scope(ScopeRule::Agent)
        .standing(true),
    )])?;
    Ok(StandingAccessPolicy(table, summary))
}

impl StandingAccessPolicy {
    /// Replaces the default title `<service_id> access`; an empty title
    /// keeps the default.
    #[must_use]
    pub fn title(self, title: impl Into<String>) -> Self {
        let service_id = self
            .0
            .entries
            .keys()
            .next()
            .and_then(|key| key.strip_suffix(".access"))
            .unwrap_or_default()
            .to_owned();
        standing_access(service_id, self.1.clone(), title.into()).unwrap_or(self)
    }

    /// Decides one request synchronously.
    pub fn decide(&self, request: &ValidationRequest) -> ValidationResult {
        self.0.decide(request)
    }
}

impl ValidationPolicy for StandingAccessPolicy {
    fn validate<'a>(&'a self, request: &'a ValidationRequest) -> BoxFuture<'a, ValidationResult> {
        self.0.validate(request)
    }
}

type PayloadFn = dyn Fn(&Value) -> Result<Value, RejectionCode> + Send + Sync;
type RequestPayloadFn = dyn Fn(&Value, &ValidationRequest) -> Canonical + Send + Sync;
type AsyncPayloadFn =
    dyn Fn(Value, ValidationRequest) -> BoxFuture<'static, Canonical> + Send + Sync;
type TextFn = dyn Fn(&Value) -> String + Send + Sync;
type RequestTextFn = dyn Fn(&Value, &ValidationRequest) -> String + Send + Sync;
type DataFn = dyn Fn(&Value, &ValidationRequest) -> Option<Value> + Send + Sync;

/// What a canonicalizer decides.
#[derive(Clone, Debug, PartialEq)]
pub enum Canonical {
    /// The canonical payload.
    Payload(Value),
    /// No canonical payload: `capability_invalid`.
    None,
    /// A rejection, with its code and `max_ttl_seconds`.
    Reject(Reject),
    /// The canonicalizer could not decide (503 `validation_unavailable`).
    Unavailable,
}

/// How a grant-table entry turns the requested payload into the canonical one.
#[derive(Clone)]
pub enum Canonicalizer {
    /// The payload must equal this value exactly (else `capability_invalid`).
    Exact(Value),
    /// A function of the payload returning the canonical payload or a
    /// rejection code (`ttl_out_of_range` carries the entry's maximum).
    Function(Arc<PayloadFn>),
    /// A function of the payload and the request.
    WithRequest(Arc<RequestPayloadFn>),
    /// An async function of the payload and the request, for live state.
    /// Decided only through [`ValidationPolicy::validate`].
    Async(Arc<AsyncPayloadFn>),
}

impl Canonicalizer {
    /// A canonicalizer from a function of the payload.
    pub fn function(
        function: impl Fn(&Value) -> Result<Value, RejectionCode> + Send + Sync + 'static,
    ) -> Self {
        Self::Function(Arc::new(function))
    }

    /// A canonicalizer from a function of the payload and the request.
    pub fn with_request(
        function: impl Fn(&Value, &ValidationRequest) -> Canonical + Send + Sync + 'static,
    ) -> Self {
        Self::WithRequest(Arc::new(function))
    }

    /// A canonicalizer from an async function of the payload and the request.
    pub fn asynchronous<F, Fut>(function: F) -> Self
    where
        F: Fn(Value, ValidationRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Canonical> + Send + 'static,
    {
        Self::Async(Arc::new(move |payload, request| {
            Box::pin(function(payload, request))
        }))
    }
}

/// Display text: static, or derived from the canonical payload (and the
/// request).
#[derive(Clone)]
pub enum Text {
    /// Fixed text.
    Static(String),
    /// Text derived from the canonical payload.
    Function(Arc<TextFn>),
    /// Text derived from the canonical payload and the request.
    WithRequest(Arc<RequestTextFn>),
}

impl Text {
    /// Text derived from the canonical payload.
    pub fn function(function: impl Fn(&Value) -> String + Send + Sync + 'static) -> Self {
        Self::Function(Arc::new(function))
    }

    /// Text derived from the canonical payload and the request.
    pub fn with_request(
        function: impl Fn(&Value, &ValidationRequest) -> String + Send + Sync + 'static,
    ) -> Self {
        Self::WithRequest(Arc::new(function))
    }

    fn render(&self, payload: &Value, request: &ValidationRequest) -> String {
        match self {
            Self::Static(text) => text.clone(),
            Self::Function(function) => function(payload),
            Self::WithRequest(function) => function(payload, request),
        }
    }
}

impl From<&str> for Text {
    fn from(text: &str) -> Self {
        Self::Static(text.to_owned())
    }
}

impl From<String> for Text {
    fn from(text: String) -> Self {
        Self::Static(text)
    }
}

/// Additional data: static, or derived from the canonical payload and the
/// request (`None` omits it).
#[derive(Clone)]
pub enum Data {
    /// Fixed data.
    Static(Value),
    /// Data derived from the canonical payload and the request.
    Function(Arc<DataFn>),
}

/// Which grant scopes a grant-table entry accepts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScopeRule {
    /// Session grants only.
    Session,
    /// Agent grants only.
    Agent,
    /// Either scope.
    #[default]
    Any,
}

impl ScopeRule {
    fn allows(self, scope: GrantScope) -> bool {
        match self {
            Self::Session => scope == GrantScope::Session,
            Self::Agent => scope == GrantScope::Agent,
            Self::Any => true,
        }
    }
}

/// One capability type's rules in a [`GrantTablePolicy`].
/// [`grant_table_policy`] refuses invalid rules.
#[derive(Clone)]
pub struct GrantPolicy {
    /// The payload canonicalizer.
    pub canonicalize: Canonicalizer,
    /// The display title.
    pub title: Text,
    /// The display summary.
    pub summary: Text,
    /// Accepted scopes (else `scope_unsupported`); default both.
    pub scope: ScopeRule,
    /// Whether standing grants are allowed (else `standing_unsupported`).
    pub standing: bool,
    /// The longest finite TTL, 1 to one year. `None` offers no finite grant
    /// and a finite request is `request_invalid`; a longer request is
    /// `ttl_out_of_range`.
    pub max_ttl_seconds: Option<i64>,
    /// The shortest finite TTL, 1 to `max_ttl_seconds`; a shorter request is
    /// `ttl_out_of_range` with `max_ttl_seconds`, the authority's only TTL
    /// code.
    pub min_ttl_seconds: Option<i64>,
    /// At most 8 distinct presets, each satisfying the entry's rules; the one
    /// equal to the requested option is not offered.
    pub approval_options: Vec<ApprovalOption>,
    /// The canonical type; default the requested type.
    pub canonical_type: Option<String>,
    /// Additional data for the answer.
    pub additional_data: Option<Data>,
}

impl GrantPolicy {
    /// An entry with an exact payload or canonicalizer, either scope, no
    /// standing, no finite grants, and no presets. Allow standing or set
    /// `max_ttl_seconds`: an entry that accepts nothing is refused.
    pub fn new(
        canonicalize: Canonicalizer,
        title: impl Into<Text>,
        summary: impl Into<Text>,
    ) -> Self {
        Self {
            canonicalize,
            title: title.into(),
            summary: summary.into(),
            scope: ScopeRule::Any,
            standing: false,
            max_ttl_seconds: None,
            min_ttl_seconds: None,
            approval_options: Vec::new(),
            canonical_type: None,
            additional_data: None,
        }
    }

    /// Sets the accepted scopes.
    #[must_use]
    pub fn scope(mut self, scope: ScopeRule) -> Self {
        self.scope = scope;
        self
    }

    /// Allows standing grants.
    #[must_use]
    pub fn standing(mut self, standing: bool) -> Self {
        self.standing = standing;
        self
    }

    /// Sets the longest finite TTL.
    #[must_use]
    pub fn max_ttl_seconds(mut self, seconds: i64) -> Self {
        self.max_ttl_seconds = Some(seconds);
        self
    }

    /// Sets the shortest finite TTL.
    #[must_use]
    pub fn min_ttl_seconds(mut self, seconds: i64) -> Self {
        self.min_ttl_seconds = Some(seconds);
        self
    }

    /// Sets the approval option presets.
    #[must_use]
    pub fn approval_options(mut self, options: Vec<ApprovalOption>) -> Self {
        self.approval_options = options;
        self
    }

    /// Sets the canonical type.
    #[must_use]
    pub fn canonical_type(mut self, canonical_type: impl Into<String>) -> Self {
        self.canonical_type = Some(canonical_type.into());
        self
    }

    /// Sets static additional data.
    #[must_use]
    pub fn additional_data(mut self, data: Value) -> Self {
        self.additional_data = Some(Data::Static(data));
        self
    }

    /// Derives additional data from the canonical payload and the request.
    #[must_use]
    pub fn additional_data_with(
        mut self,
        function: impl Fn(&Value, &ValidationRequest) -> Option<Value> + Send + Sync + 'static,
    ) -> Self {
        self.additional_data = Some(Data::Function(Arc::new(function)));
        self
    }

    fn permits(&self, option: &GrantOption) -> bool {
        self.scope.allows(option.scope)
            && if option.standing {
                self.standing
            } else {
                self.ttl_allowed(option.ttl_seconds)
            }
    }

    fn ttl_allowed(&self, ttl: Option<i64>) -> bool {
        match (self.max_ttl_seconds, ttl) {
            (Some(maximum), Some(ttl)) => {
                ttl <= maximum && ttl >= self.min_ttl_seconds.unwrap_or(1)
            }
            _ => false,
        }
    }

    fn check(&self) -> Result<(), String> {
        if let Some(maximum) = self.max_ttl_seconds
            && !(1..=MAX_FINITE_TTL_SECONDS).contains(&maximum)
        {
            return Err("max_ttl_seconds is 1 to 31536000".into());
        }
        if let Some(minimum) = self.min_ttl_seconds
            && self
                .max_ttl_seconds
                .is_none_or(|maximum| !(1..=maximum).contains(&minimum))
        {
            return Err("min_ttl_seconds is 1 to max_ttl_seconds".into());
        }
        if !self.standing && self.max_ttl_seconds.is_none() {
            return Err("the entry accepts no grant: allow standing or set max_ttl_seconds".into());
        }
        if let Some(canonical_type) = &self.canonical_type
            && !(1..=128).contains(&canonical_type.len())
        {
            return Err("canonical_type is 1 to 128 bytes".into());
        }
        for text in [&self.title, &self.summary] {
            if matches!(text, Text::Static(value) if value.is_empty()) {
                return Err("the title and summary are not empty".into());
            }
        }
        if self.approval_options.len() > MAX_APPROVAL_OPTIONS {
            return Err("at most 8 approval options".into());
        }
        for (index, preset) in self.approval_options.iter().enumerate() {
            if !(1..=80).contains(&preset.label.len())
                || !preset.option.is_valid()
                || !self.permits(&preset.option)
            {
                return Err(
                    "every approval option is valid and satisfies the entry's rules".into(),
                );
            }
            if self.approval_options[..index]
                .iter()
                .any(|earlier| earlier.option == preset.option)
            {
                return Err("approval options are distinct".into());
            }
        }
        Ok(())
    }

    /// The rest of the decision once the payload is canonical.
    fn finish(&self, request: &ValidationRequest, canonical: Canonical) -> ValidationResult {
        let payload = match canonical {
            Canonical::Payload(payload) => payload,
            Canonical::None => {
                return ValidationResult::reject_with(RejectionCode::CapabilityInvalid);
            }
            Canonical::Reject(reject) => return ValidationResult::Reject(reject),
            Canonical::Unavailable => return ValidationResult::Unavailable,
        };
        let requested = request.requested;
        if !self.scope.allows(requested.scope) {
            return ValidationResult::reject_with(RejectionCode::ScopeUnsupported);
        }
        if requested.standing {
            if !self.standing {
                return ValidationResult::reject_with(RejectionCode::StandingUnsupported);
            }
        } else {
            let Some(maximum) = self.max_ttl_seconds else {
                // A finite request for a standing-only capability.
                return ValidationResult::reject_with(RejectionCode::RequestInvalid);
            };
            if !self.ttl_allowed(requested.ttl_seconds) {
                return ValidationResult::ttl_out_of_range(maximum);
            }
        }
        let options = self
            .approval_options
            .iter()
            .filter(|preset| preset.option != requested)
            .cloned()
            .collect();
        let mut accept = Accept::new(
            self.canonical_type
                .clone()
                .unwrap_or_else(|| request.capability_type.clone()),
            payload.clone(),
            self.title.render(&payload, request),
            self.summary.render(&payload, request),
        )
        .approval_options(options);
        accept.additional_data = match &self.additional_data {
            None => None,
            Some(Data::Static(value)) => Some(value.clone()),
            Some(Data::Function(function)) => function(&payload, request),
        };
        ValidationResult::Accept(accept)
    }

    fn canonical_now(&self, request: &ValidationRequest) -> Option<Canonical> {
        Some(match &self.canonicalize {
            Canonicalizer::Exact(expected) if *expected == request.payload => {
                Canonical::Payload(expected.clone())
            }
            Canonicalizer::Exact(_) => Canonical::None,
            Canonicalizer::Function(function) => match function(&request.payload) {
                Ok(payload) => Canonical::Payload(payload),
                Err(RejectionCode::TtlOutOfRange) => Canonical::Reject(Reject {
                    code: Some(RejectionCode::TtlOutOfRange),
                    max_ttl_seconds: Some(self.max_ttl_seconds.unwrap_or(MAX_FINITE_TTL_SECONDS)),
                }),
                Err(code) => Canonical::Reject(Reject {
                    code: Some(code),
                    max_ttl_seconds: None,
                }),
            },
            Canonicalizer::WithRequest(function) => function(&request.payload, request),
            Canonicalizer::Async(_) => return None,
        })
    }
}

/// A per-type grant table: each capability type maps to its rules. A type
/// not in the table is `capability_invalid`.
#[derive(Clone, Default)]
pub struct GrantTablePolicy {
    entries: BTreeMap<String, GrantPolicy>,
}

/// A grant-table policy from `(type, rules)` pairs. An empty table or an
/// invalid entry is an error.
pub fn grant_table_policy<I, S>(entries: I) -> Result<GrantTablePolicy, GrantPolicyError>
where
    I: IntoIterator<Item = (S, GrantPolicy)>,
    S: Into<String>,
{
    let entries: BTreeMap<String, GrantPolicy> = entries
        .into_iter()
        .map(|(name, policy)| (name.into(), policy))
        .collect();
    if entries.is_empty() {
        return Err(GrantPolicyError::new(
            "a grant table needs at least one entry",
        ));
    }
    for (name, entry) in &entries {
        entry
            .check()
            .map_err(|message| GrantPolicyError::new(format!("{name}: {message}")))?;
    }
    Ok(GrantTablePolicy { entries })
}

impl GrantTablePolicy {
    /// Decides one request synchronously, in order: type and payload, scope,
    /// standing, then finite rules. An entry with an async canonicalizer is
    /// decided only through [`ValidationPolicy::validate`]; here it is
    /// [`ValidationResult::Unavailable`].
    pub fn decide(&self, request: &ValidationRequest) -> ValidationResult {
        let Some(entry) = self.entries.get(&request.capability_type) else {
            return ValidationResult::reject_with(RejectionCode::CapabilityInvalid);
        };
        match entry.canonical_now(request) {
            Some(canonical) => entry.finish(request, canonical),
            None => ValidationResult::Unavailable,
        }
    }
}

impl ValidationPolicy for GrantTablePolicy {
    fn validate<'a>(&'a self, request: &'a ValidationRequest) -> BoxFuture<'a, ValidationResult> {
        Box::pin(async move {
            let Some(entry) = self.entries.get(&request.capability_type) else {
                return ValidationResult::reject_with(RejectionCode::CapabilityInvalid);
            };
            let canonical = match (&entry.canonicalize, entry.canonical_now(request)) {
                (_, Some(canonical)) => canonical,
                (Canonicalizer::Async(function), None) => {
                    function(request.payload.clone(), request.clone()).await
                }
                (_, None) => Canonical::Unavailable,
            };
            entry.finish(request, canonical)
        })
    }
}

/// A callback's HTTP answer, framework-neutral.
#[derive(Clone, Debug, PartialEq)]
pub struct CallbackResponse {
    /// The status.
    pub status: StatusCode,
    /// The JSON body; `None` for 204.
    pub body: Option<Value>,
    /// Extra response headers (`Allow: POST` on a 405).
    pub headers: HeaderMap,
}

impl CallbackResponse {
    fn new(status: StatusCode, body: Option<Value>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        Self {
            status,
            body,
            headers,
        }
    }

    /// The error's status and default JSON body; a 405 adds `Allow: POST`.
    pub fn error(error: &ResourceError) -> Self {
        let mut response = Self::new(error.status(), Some(error.body()));
        if error.category() == ErrorCategory::MethodNotAllowed {
            response
                .headers
                .insert(http::header::ALLOW, http::HeaderValue::from_static("POST"));
        }
        response
    }

    fn method_not_allowed() -> Self {
        Self::error(&ResourceError::new(ErrorCategory::MethodNotAllowed))
    }
}

/// Handles a validation callback in the specified order: method `POST`
/// (else 405 `method_not_allowed`), callback credential (401), body at most
/// 64 KiB (413 `request_too_large`), strict decode (otherwise
/// `{"valid": false, "rejection_code": "request_invalid"}`), policy, then the
/// answer builder (500 on a policy bug, 503 `validation_unavailable` when the
/// policy returns [`ValidationResult::Unavailable`]). Adapters must check the credential before reading
/// the body; [`check_callback`] is exposed for that.
pub async fn handle_validation(
    config: &ResourceConfig,
    policy: &dyn ValidationPolicy,
    method: &Method,
    headers: &HeaderMap,
    body: &[u8],
) -> CallbackResponse {
    if *method != Method::POST {
        return CallbackResponse::method_not_allowed();
    }
    if let Err(error) = check_callback(config, headers) {
        return CallbackResponse::error(&error);
    }
    if body.len() > MAX_VALIDATION_BODY_BYTES {
        return CallbackResponse::error(&ErrorCategory::RequestTooLarge.into());
    }
    let Some(request) = ValidationRequest::decode(body) else {
        return CallbackResponse::new(
            StatusCode::OK,
            Some(json!({"valid": false, "rejection_code": "request_invalid"})),
        );
    };
    let result = policy.validate(&request).await;
    match build_validation_answer(&request.requested, &result) {
        Ok(answer) => CallbackResponse::new(StatusCode::OK, Some(answer)),
        Err(error) => CallbackResponse::error(&error),
    }
}

/// A revocation pushed by the authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevocationNotice {
    /// The revoked grant.
    pub grant_id: String,
    /// When it was revoked (Unix seconds), if the authority said.
    pub revoked_at: Option<i64>,
    /// The revocation reason, if any.
    pub reason: Option<String>,
}

/// Parses a revocation body leniently: a JSON object with a non-empty string
/// `grant_id`; `revoked_at` absent, null, an integer, or an RFC 3339 string;
/// `reason` absent, null, or a string; unknown members ignored. Over 16 KiB
/// is 413 `revocation_too_large`; anything else invalid is 400
/// `revocation_invalid`.
pub fn parse_revocation(body: &[u8]) -> Result<RevocationNotice, ResourceError> {
    if body.len() > MAX_REVOCATION_BODY_BYTES {
        return Err(ErrorCategory::RevocationTooLarge.into());
    }
    let invalid = || ResourceError::new(ErrorCategory::RevocationInvalid);
    let value = strict_json::from_slice(body).ok_or_else(invalid)?;
    let object = value.as_object().ok_or_else(invalid)?;
    let grant_id = object
        .get("grant_id")
        .and_then(Value::as_str)
        .filter(|grant| !grant.is_empty())
        .ok_or_else(invalid)?;
    let revoked_at = match object.get("revoked_at") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(
            time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
                .map_err(|_| invalid())?
                .unix_timestamp(),
        ),
        Some(value) => Some(value.as_i64().ok_or_else(invalid)?),
    };
    let reason = match object.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(reason)) => Some(reason.clone()),
        Some(_) => return Err(invalid()),
    };
    Ok(RevocationNotice {
        grant_id: grant_id.to_owned(),
        revoked_at,
        reason,
    })
}

/// A revocation hook failed; the handler answers 503 so the authority retries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HookError;

impl std::fmt::Display for HookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("revocation hook failed")
    }
}

impl std::error::Error for HookError {}

type HookFn = dyn Fn(RevocationNotice) -> BoxFuture<'static, Result<(), HookError>> + Send + Sync;

/// Receives revocation notices, for services that keep grant state.
#[derive(Clone)]
pub struct RevocationHook(Arc<HookFn>);

impl RevocationHook {
    /// A hook from an async closure.
    pub fn new<F, Fut>(hook: F) -> Self
    where
        F: Fn(RevocationNotice) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), HookError>> + Send + 'static,
    {
        Self(Arc::new(move |notice| Box::pin(hook(notice))))
    }

    /// Calls the hook.
    pub async fn call(&self, notice: RevocationNotice) -> Result<(), HookError> {
        (self.0)(notice).await
    }
}

impl std::fmt::Debug for RevocationHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RevocationHook")
    }
}

/// Handles a revocation in the specified order: method `POST` (else 405
/// `method_not_allowed`), callback credential (401, before the body is
/// read), size (413), lenient parse (400), then the optional hook. 204 once
/// the hook returns; 503 `revocation_unavailable` when it fails so the
/// authority retries.
pub async fn handle_revocation(
    config: &ResourceConfig,
    hook: Option<&RevocationHook>,
    method: &Method,
    headers: &HeaderMap,
    body: &[u8],
) -> (CallbackResponse, Option<RevocationNotice>) {
    if *method != Method::POST {
        return (CallbackResponse::method_not_allowed(), None);
    }
    if let Err(error) = check_callback(config, headers) {
        return (CallbackResponse::error(&error), None);
    }
    let notice = match parse_revocation(body) {
        Ok(notice) => notice,
        Err(error) => return (CallbackResponse::error(&error), None),
    };
    if let Some(hook) = hook
        && hook.call(notice.clone()).await.is_err()
    {
        return (
            CallbackResponse::error(&ErrorCategory::RevocationUnavailable.into()),
            Some(notice),
        );
    }
    (
        CallbackResponse::new(StatusCode::NO_CONTENT, None),
        Some(notice),
    )
}
