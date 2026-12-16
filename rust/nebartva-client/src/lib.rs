use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue, Request as HttpRequest, Uri};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_SOCKET_PATH: &str = "/run/nebartva/request-signer.sock";
pub const ASSERTION_ENV: &str = "NEBARTVA_SESSION_ASSERTION";
pub const SOCKET_ENV: &str = "NEBARTVA_REQUEST_SIGNER_SOCKET";
pub const HEADER_NAME: &str = "Nebartva-Request";
const PROTOCOL_VERSION: &str = "nebartva.signer.v1";
const ATTESTATION_VERSION: &str = "nebartva.request-attestation.v1";
const AUTHORIZATION_VERSION: &str = "nebartva.request-authorization.v1";
/// A relayed attestation nests a complete request attestation, so the token a
/// resource service forwards may reach 32 KiB.
const MAXIMUM_FORWARDED_ATTESTATION_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    IdentityUnavailable,
    RequestInvalid,
    SignerUnavailable,
    SignerRejected,
    SignerResponseInvalid,
    AuthorityResponseInvalid,
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::IdentityUnavailable => "identity_unavailable",
            Self::RequestInvalid => "request_invalid",
            Self::SignerUnavailable => "signer_unavailable",
            Self::SignerRejected => "signer_rejected",
            Self::SignerResponseInvalid => "signer_response_invalid",
            Self::AuthorityResponseInvalid => "authority_response_invalid",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone)]
pub struct Client {
    socket_path: PathBuf,
    assertion: String,
    timeout: Duration,
    service_origins: BTreeMap<String, ServiceOrigin>,
}

#[derive(Clone)]
struct ServiceOrigin {
    scheme: String,
    authority: String,
}

impl Client {
    pub fn from_environment() -> Result<Self, Error> {
        let assertion = std::env::var(ASSERTION_ENV).unwrap_or_default();
        if assertion.trim().is_empty() || assertion.trim() != assertion {
            return Err(Error::IdentityUnavailable);
        }
        let socket = std::env::var(SOCKET_ENV).unwrap_or_else(|_| DEFAULT_SOCKET_PATH.into());
        Self::new(socket, assertion)
    }

    pub fn new(socket_path: impl Into<PathBuf>, assertion: String) -> Result<Self, Error> {
        if assertion.is_empty() || assertion.len() > 16 * 1024 || assertion.trim() != assertion {
            return Err(Error::IdentityUnavailable);
        }
        let socket_path = socket_path.into();
        if !socket_path.is_absolute() {
            return Err(Error::RequestInvalid);
        }
        Ok(Self {
            socket_path,
            assertion,
            timeout: Duration::from_secs(5),
            service_origins: BTreeMap::new(),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self, Error> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(Error::RequestInvalid);
        }
        self.timeout = timeout;
        Ok(self)
    }

    pub fn with_service_origin(mut self, service_id: &str, origin: &str) -> Result<Self, Error> {
        if !valid_id(service_id) || self.service_origins.contains_key(service_id) {
            return Err(Error::RequestInvalid);
        }
        self.service_origins
            .insert(service_id.to_owned(), ServiceOrigin::parse(origin)?);
        Ok(self)
    }

    pub fn attest(&self, request: Request<'_>) -> Result<Attestation, Error> {
        request.validate()?;
        let payload = SignerRequest {
            version: PROTOCOL_VERSION,
            assertion: &self.assertion,
            service_id: request.service_id,
            method: request.method,
            path_query: request.path_query,
            headers: request.headers,
            body_b64: URL_SAFE_NO_PAD.encode(request.body),
            idempotency_key: request.idempotency_key,
        };
        let mut encoded = serde_json::to_vec(&payload).map_err(|_| Error::RequestInvalid)?;
        encoded.push(b'\n');
        let mut stream =
            UnixStream::connect(&self.socket_path).map_err(|_| Error::SignerUnavailable)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|_| Error::SignerUnavailable)?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|_| Error::SignerUnavailable)?;
        stream
            .write_all(&encoded)
            .map_err(|_| Error::SignerUnavailable)?;
        let mut response = Vec::new();
        BufReader::new(stream)
            .take(64 * 1024)
            .read_until(b'\n', &mut response)
            .map_err(|_| Error::SignerResponseInvalid)?;
        if response.last() != Some(&b'\n') {
            return Err(Error::SignerResponseInvalid);
        }
        response.pop();
        if let Ok(value) = serde_json::from_slice::<SignerResponse>(&response) {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::SignerResponseInvalid)?
                .as_secs() as i64;
            if value.version == PROTOCOL_VERSION
                && !value.attestation.is_empty()
                && !value.correlation_id.is_empty()
                && value.expires_at > now
            {
                return Ok(Attestation {
                    compact: value.attestation,
                    correlation_id: value.correlation_id,
                    expires_at: value.expires_at,
                });
            }
        }
        if let Ok(value) = serde_json::from_slice::<ErrorResponse>(&response)
            && value.version == PROTOCOL_VERSION
            && !value.error.is_empty()
        {
            return Err(Error::SignerRejected);
        }
        Err(Error::SignerResponseInvalid)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn attach_http_request<B: AsRef<[u8]>>(
        &self,
        service_id: &str,
        request: &mut HttpRequest<B>,
        idempotency_key: Option<&str>,
    ) -> Result<Attestation, Error> {
        if request.headers_mut().remove(HEADER_NAME).is_some() {
            return Err(Error::RequestInvalid);
        }
        let origin = self
            .service_origins
            .get(service_id)
            .ok_or(Error::RequestInvalid)?;
        origin.validate_request(request.uri())?;
        let binding = RequestBinding::from_http_request(request, idempotency_key)?;
        let result = self.attest(Request {
            service_id,
            method: &binding.method,
            path_query: &binding.path_query,
            headers: binding.headers,
            body: request.body().as_ref(),
            idempotency_key,
        })?;
        let header = HeaderValue::from_str(result.header_value())
            .map_err(|_| Error::SignerResponseInvalid)?;
        request.headers_mut().insert(HEADER_NAME, header);
        Ok(result)
    }
}

impl ServiceOrigin {
    fn parse(value: &str) -> Result<Self, Error> {
        if value.is_empty() || value.trim() != value || value.contains('@') {
            return Err(Error::RequestInvalid);
        }
        let uri: Uri = value.parse().map_err(|_| Error::RequestInvalid)?;
        let scheme = uri.scheme_str().ok_or(Error::RequestInvalid)?;
        let authority = uri.authority().ok_or(Error::RequestInvalid)?.as_str();
        if scheme.is_empty()
            || authority.is_empty()
            || uri.query().is_some()
            || uri.path() != "/"
            || uri
                .path_and_query()
                .is_some_and(|value| value.as_str() != "/")
        {
            return Err(Error::RequestInvalid);
        }
        Ok(Self {
            scheme: scheme.to_owned(),
            authority: authority.to_owned(),
        })
    }

    fn validate_request(&self, uri: &Uri) -> Result<(), Error> {
        let scheme = uri.scheme_str().ok_or(Error::RequestInvalid)?;
        let authority = uri.authority().ok_or(Error::RequestInvalid)?.as_str();
        if authority.contains('@') || scheme != self.scheme || authority != self.authority {
            return Err(Error::RequestInvalid);
        }
        Ok(())
    }
}

pub struct Request<'a> {
    pub service_id: &'a str,
    pub method: &'a str,
    pub path_query: &'a str,
    pub headers: BTreeMap<String, String>,
    pub body: &'a [u8],
    pub idempotency_key: Option<&'a str>,
}

impl Request<'_> {
    fn validate(&self) -> Result<(), Error> {
        if !valid_id(self.service_id) {
            return Err(Error::RequestInvalid);
        }
        validate_request_parts(
            self.method,
            self.path_query,
            &self.headers,
            self.body.len(),
            self.idempotency_key,
        )
    }
}

pub struct Attestation {
    compact: String,
    correlation_id: String,
    expires_at: i64,
}

#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RequestBinding {
    pub method: String,
    pub path_query: String,
    pub headers: BTreeMap<String, String>,
    pub body_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub idempotency_key: String,
}

impl RequestBinding {
    pub fn from_http_request<B: AsRef<[u8]>>(
        request: &HttpRequest<B>,
        idempotency_key: Option<&str>,
    ) -> Result<Self, Error> {
        let path_query = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str())
            .ok_or(Error::RequestInvalid)?;
        let headers = selected_headers(request.headers())?;
        validate_request_parts(
            request.method().as_str(),
            path_query,
            &headers,
            request.body().as_ref().len(),
            idempotency_key,
        )?;
        let digest = Sha256::digest(request.body().as_ref());
        Ok(Self {
            method: request.method().as_str().to_owned(),
            path_query: path_query.to_owned(),
            headers,
            body_sha256: URL_SAFE_NO_PAD.encode(digest),
            idempotency_key: idempotency_key.unwrap_or_default().to_owned(),
        })
    }

    fn validate(&self) -> Result<(), Error> {
        validate_request_parts(
            &self.method,
            &self.path_query,
            &self.headers,
            0,
            (!self.idempotency_key.is_empty()).then_some(self.idempotency_key.as_str()),
        )?;
        let digest = URL_SAFE_NO_PAD
            .decode(&self.body_sha256)
            .map_err(|_| Error::RequestInvalid)?;
        if digest.len() != 32 || URL_SAFE_NO_PAD.encode(&digest) != self.body_sha256 {
            return Err(Error::RequestInvalid);
        }
        Ok(())
    }
}

/// The scope of an authorization check or of the grant that answered it.
/// Checks default to `Session`: Nebartva decides whether a session grant or the
/// agent's grant covers the verified session. `Agent` asks are deprecated.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    #[default]
    Session,
    Agent,
}

/// Optional response detail for an authorization request. `Coverage` asks the
/// authority to add `covered_by`, `standing`, and `overridden` to its answer.
/// Older authorities reject the field, so send it only once the authority
/// supports it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ResponseDetail {
    Coverage,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestAttestationClaims {
    pub version: String,
    pub signer_id: String,
    assertion: String,
    #[serde(rename = "aud")]
    pub service_id: String,
    pub request: RequestBinding,
    pub jti: String,
    #[serde(rename = "iat")]
    pub issued_at: i64,
    #[serde(rename = "exp")]
    pub expires_at: i64,
}

impl RequestAttestationClaims {
    pub fn from_json(data: &[u8]) -> Result<Self, Error> {
        let value: Self = serde_json::from_slice(data).map_err(|_| Error::RequestInvalid)?;
        if value.version != ATTESTATION_VERSION
            || !valid_id(&value.signer_id)
            || !valid_id(&value.service_id)
            || value.assertion.is_empty()
            || value.jti.len() < 22
            || value.jti.len() > 128
            || value.expires_at <= value.issued_at
            || value.expires_at - value.issued_at > 60
            || value.request.validate().is_err()
        {
            return Err(Error::RequestInvalid);
        }
        Ok(value)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    #[serde(rename = "type")]
    pub capability_type: String,
    pub payload: serde_json::Value,
    /// Omitted on the wire means a session check.
    #[serde(default)]
    pub scope: Scope,
}

impl Capability {
    /// The default check: is the verified session covered for this exact
    /// capability, by a session grant or by the agent's grant.
    pub fn session(capability_type: impl Into<String>, payload: serde_json::Value) -> Self {
        Self {
            capability_type: capability_type.into(),
            payload,
            scope: Scope::Session,
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationMetadata {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub correlation_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_revision: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationRequest {
    pub version: String,
    request_attestation: String,
    pub observed_request: RequestBinding,
    pub capability: Capability,
    pub operation: OperationMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_detail: Option<ResponseDetail>,
    /// Asks the authority to return the verified principal in an allow.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_principal: bool,
}

impl AuthorizationRequest {
    pub fn new(
        request_attestation: String,
        observed_request: RequestBinding,
        capability: Capability,
        operation: OperationMetadata,
    ) -> Result<Self, Error> {
        if request_attestation.is_empty()
            || request_attestation.len() > MAXIMUM_FORWARDED_ATTESTATION_BYTES
            || request_attestation.trim() != request_attestation
            || observed_request.validate().is_err()
            || capability.validate().is_err()
            || operation.validate().is_err()
        {
            return Err(Error::RequestInvalid);
        }
        Ok(Self {
            version: AUTHORIZATION_VERSION.to_owned(),
            request_attestation,
            observed_request,
            capability,
            operation,
            response_detail: None,
            include_principal: false,
        })
    }

    /// Asks for the verified principal in an allow. Take identity from it;
    /// never decode the attestation, which may be a relayed attestation.
    pub fn with_principal(mut self) -> Self {
        self.include_principal = true;
        self
    }

    /// Opts into the coverage fields of the authority's answer.
    pub fn with_coverage_detail(mut self) -> Self {
        self.response_detail = Some(ResponseDetail::Coverage);
        self
    }

    pub fn from_json(data: &[u8]) -> Result<Self, Error> {
        let value: Self = serde_json::from_slice(data).map_err(|_| Error::RequestInvalid)?;
        if value.version != AUTHORIZATION_VERSION
            || value.request_attestation.is_empty()
            || value.request_attestation.len() > MAXIMUM_FORWARDED_ATTESTATION_BYTES
            || value.request_attestation.trim() != value.request_attestation
            || value.observed_request.validate().is_err()
            || value.capability.validate().is_err()
            || value.operation.validate().is_err()
        {
            return Err(Error::RequestInvalid);
        }
        Ok(value)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationResponse {
    pub version: String,
    pub allowed: bool,
    #[serde(default)]
    pub grant_id: String,
    #[serde(default)]
    pub scope: Option<Scope>,
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub correlation_id: String,
    pub retry: bool,
    /// Present only when the request opted into `ResponseDetail::Coverage`:
    /// whether a session grant or the agent's grant covers the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covered_by: Option<Scope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overridden: Option<bool>,
    /// Present only in an allow whose request asked for the principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<VerifiedPrincipal>,
}

/// The identity the authority verified. For a relayed attestation it is the
/// inbound principal and `relay_id` names the relay.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VerifiedPrincipal {
    pub agent_id: String,
    pub runtime_id: String,
    pub session_fingerprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub relay_id: String,
}

impl AuthorizationResponse {
    /// Validates an authority answer. It does not interpret `retry`: an
    /// allow with `retry` set means the attestation was already used and the
    /// authority is repeating its recorded answer. Callers that must refuse
    /// replays check `retry` themselves, as the resource packages do
    /// (`replay_detected`).
    pub fn from_json(data: &[u8]) -> Result<Self, Error> {
        let value: Self =
            serde_json::from_slice(data).map_err(|_| Error::AuthorityResponseInvalid)?;
        if value.version != AUTHORIZATION_VERSION
            || value.grant_id.len() > 128
            || value.reason.len() > 128
            || value.correlation_id.len() > 128
            || (value.allowed && (value.grant_id.is_empty() || value.scope.is_none()))
            || (!value.allowed && (!value.grant_id.is_empty() || value.reason.is_empty()))
            || !value.valid_coverage()
            || !value.valid_principal()
        {
            return Err(Error::AuthorityResponseInvalid);
        }
        Ok(value)
    }

    fn valid_principal(&self) -> bool {
        match &self.principal {
            None => true,
            Some(principal) => {
                self.allowed
                    && valid_agent_id(&principal.agent_id)
                    && valid_id(&principal.runtime_id)
                    && !principal.session_fingerprint.is_empty()
                    && principal.session_fingerprint.len() <= 128
                    && (principal.relay_id.is_empty() || valid_id(&principal.relay_id))
            }
        }
    }

    // Coverage fields are absent unless requested; when present they must
    // agree with each other and with the V1 fields.
    fn valid_coverage(&self) -> bool {
        match (self.covered_by, self.standing, self.overridden) {
            (None, None, None) => true,
            (covered_by, Some(standing), Some(overridden)) => {
                if self.allowed {
                    covered_by.is_some()
                        && covered_by == self.scope
                        && standing == self.expires_at.is_none()
                } else {
                    covered_by.is_none() && !standing && !overridden
                }
            }
            _ => false,
        }
    }
}

impl Capability {
    fn validate(&self) -> Result<(), Error> {
        if self.capability_type.is_empty()
            || self.capability_type.len() > 128
            || serde_json::to_vec(&self.payload)
                .map_err(|_| Error::RequestInvalid)?
                .len()
                > 64 * 1024
        {
            return Err(Error::RequestInvalid);
        }
        Ok(())
    }
}

impl OperationMetadata {
    fn validate(&self) -> Result<(), Error> {
        if self.correlation_id.len() > 128
            || self.operation_id.len() > 256
            || self.expected_revision.len() > 256
        {
            return Err(Error::RequestInvalid);
        }
        Ok(())
    }
}

impl Attestation {
    pub fn header_value(&self) -> &str {
        &self.compact
    }
    pub fn correlation_id(&self) -> &str {
        &self.correlation_id
    }
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct SignerRequest<'a> {
    version: &'static str,
    assertion: &'a str,
    service_id: &'a str,
    method: &'a str,
    path_query: &'a str,
    headers: BTreeMap<String, String>,
    body_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    idempotency_key: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerResponse {
    version: String,
    attestation: String,
    correlation_id: String,
    expires_at: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorResponse {
    version: String,
    error: String,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || (index > 0 && (byte == b'_' || byte == b'-'))
        })
}

/// An agent ID: an ordinary ID, or a principal issuer's prefix, a dot, and a
/// suffix of 1 to 64 characters of `[a-z0-9-]`.
fn valid_agent_id(value: &str) -> bool {
    if valid_id(value) {
        return true;
    }
    match value.split_once('.') {
        Some((prefix, suffix)) => {
            valid_id(prefix)
                && prefix.len() <= 63
                && !suffix.is_empty()
                && suffix.len() <= 64
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }
        None => false,
    }
}

fn selected_headers(headers: &HeaderMap) -> Result<BTreeMap<String, String>, Error> {
    let mut selected = BTreeMap::new();
    for name in ["content-type", "idempotency-key"] {
        let values = headers.get_all(name);
        let mut values = values.iter();
        let Some(value) = values.next() else {
            continue;
        };
        if values.next().is_some() {
            return Err(Error::RequestInvalid);
        }
        let value = value.to_str().map_err(|_| Error::RequestInvalid)?;
        selected.insert(name.to_owned(), value.to_owned());
    }
    Ok(selected)
}

fn validate_request_parts(
    method: &str,
    path_query: &str,
    headers: &BTreeMap<String, String>,
    body_len: usize,
    idempotency_key: Option<&str>,
) -> Result<(), Error> {
    if method.is_empty()
        || method.len() > 16
        || method.bytes().any(|value| !value.is_ascii_uppercase())
        || !path_query.starts_with('/')
        || path_query.len() > 4096
        || path_query
            .chars()
            .any(|value| matches!(value, '\r' | '\n' | '#'))
        || body_len > 16 * 1024 * 1024
        || headers.len() > 8
    {
        return Err(Error::RequestInvalid);
    }
    let parsed: Uri = path_query.parse().map_err(|_| Error::RequestInvalid)?;
    if parsed.scheme().is_some()
        || parsed.authority().is_some()
        || parsed.path_and_query().map(|value| value.as_str()) != Some(path_query)
    {
        return Err(Error::RequestInvalid);
    }
    for (name, value) in headers {
        if (name != "content-type" && name != "idempotency-key")
            || value.is_empty()
            || value.len() > 512
            || value.trim() != value
            || value.chars().any(|item| matches!(item, '\r' | '\n'))
        {
            return Err(Error::RequestInvalid);
        }
    }
    match idempotency_key {
        Some(value)
            if value.is_empty()
                || value.len() > 256
                || value.trim() != value
                || headers.get("idempotency-key").map(String::as_str) != Some(value) =>
        {
            return Err(Error::RequestInvalid);
        }
        None if headers.contains_key("idempotency-key") => return Err(Error::RequestInvalid),
        _ => {}
    }
    Ok(())
}

/// Path of the service grant status endpoint for `grant_id`, for a request
/// to the authority's service listener authenticated with the service token.
pub fn grant_status_path(grant_id: &str) -> Result<String, Error> {
    if !valid_grant_id(grant_id) {
        return Err(Error::RequestInvalid);
    }
    Ok(format!("/v1/grants/{grant_id}"))
}

fn valid_grant_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

/// Authority answer from `GET /v1/grants/{grant_id}` for a grant the calling
/// service owns. Times are Unix seconds; `expires_at: None` is a standing grant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantStatus {
    pub grant_id: String,
    pub active: bool,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

impl GrantStatus {
    /// Parses a status response strictly. The body must describe exactly the
    /// grant that was requested and must be internally consistent.
    pub fn from_json(data: &[u8], expected_grant_id: &str) -> Result<Self, Error> {
        // serde treats a missing Option as None; the contract always sends
        // all four fields, so require them explicitly.
        let raw: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(data).map_err(|_| Error::AuthorityResponseInvalid)?;
        if raw.len() != 4
            || !["grant_id", "active", "expires_at", "revoked_at"]
                .iter()
                .all(|key| raw.contains_key(*key))
        {
            return Err(Error::AuthorityResponseInvalid);
        }
        let value: Self = serde_json::from_value(serde_json::Value::Object(raw))
            .map_err(|_| Error::AuthorityResponseInvalid)?;
        if value.grant_id != expected_grant_id
            || !valid_grant_id(&value.grant_id)
            || (value.active && value.revoked_at.is_some())
            || value.expires_at.is_some_and(|at| at <= 0)
            || value.revoked_at.is_some_and(|at| at <= 0)
        {
            return Err(Error::AuthorityResponseInvalid);
        }
        Ok(value)
    }

    /// Fail-closed liveness: active, never revoked, and not past expiry at
    /// `now_unix` even if the authority's answer is slightly stale.
    pub fn is_active_at(&self, now_unix: i64) -> bool {
        self.active && self.revoked_at.is_none() && self.expires_at.is_none_or(|at| at > now_unix)
    }
}

/// Body of Nebartva's revocation push to
/// `POST {callback_origin}/.well-known/nebartva/revocations`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationNotification {
    pub grant_id: String,
    pub revoked_at: i64,
    pub reason: String,
}

impl RevocationNotification {
    pub fn from_json(data: &[u8]) -> Result<Self, Error> {
        if data.len() > 8 * 1024 {
            return Err(Error::AuthorityResponseInvalid);
        }
        let value: Self =
            serde_json::from_slice(data).map_err(|_| Error::AuthorityResponseInvalid)?;
        if !valid_grant_id(&value.grant_id) || value.revoked_at <= 0 || value.reason.len() > 500 {
            return Err(Error::AuthorityResponseInvalid);
        }
        Ok(value)
    }
}

/// Checks an authority callback's `Authorization` header (validation and
/// revocation pushes) against the service's validation callback token in
/// constant time.
pub fn callback_authorized(authorization_header: &str, validation_token: &str) -> bool {
    if validation_token.is_empty() {
        return false;
    }
    let expected = Sha256::digest(format!("Bearer {validation_token}").as_bytes());
    let supplied = Sha256::digest(authorization_header.as_bytes());
    expected
        .iter()
        .zip(supplied.iter())
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    fn signer_response(
        listener: UnixListener,
        inspect: impl FnOnce(&serde_json::Value) + Send + 'static,
    ) {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        inspect(&value);
        writeln!(&mut &stream, "{{\"version\":\"{PROTOCOL_VERSION}\",\"attestation\":\"a.b.c\",\"correlation_id\":\"synthetic-correlation\",\"expires_at\":4102444800}}").unwrap();
    }

    #[test]
    fn sends_exact_fixture_shape_without_debugging_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("signer.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let worker = thread::spawn(move || {
            signer_response(listener, |value| {
                assert_eq!(value["version"], PROTOCOL_VERSION);
                assert_eq!(value["body_b64"], "e30");
            })
        });
        let client = Client::new(&socket, "secret.assertion.value".into()).unwrap();
        let result = client
            .attest(Request {
                service_id: "canary",
                method: "POST",
                path_query: "/v1/read",
                headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
                body: b"{}",
                idempotency_key: None,
            })
            .unwrap();
        assert_eq!(result.header_value(), "a.b.c");
        assert!(!Error::SignerRejected.to_string().contains("secret"));
        worker.join().unwrap();
    }

    #[test]
    fn attaches_only_to_the_configured_absolute_service_origin() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("signer.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let worker = thread::spawn(move || {
            signer_response(listener, |value| {
                assert_eq!(value["service_id"], "canary");
                assert_eq!(value["method"], "POST");
                assert_eq!(value["path_query"], "/v1/read?format=json");
                assert_eq!(value["headers"]["content-type"], "application/json");
                assert_eq!(value["headers"]["idempotency-key"], "operation-1");
                assert_eq!(value["idempotency_key"], "operation-1");
                assert_eq!(value["body_b64"], "e30");
            })
        });
        let client = Client::new(&socket, "secret.assertion.value".into())
            .unwrap()
            .with_service_origin("canary", "https://canary.example.test")
            .unwrap();
        let mut request = HttpRequest::builder()
            .method("POST")
            .uri("https://canary.example.test/v1/read?format=json")
            .header("content-type", "application/json")
            .header("idempotency-key", "operation-1")
            .body(b"{}".to_vec())
            .unwrap();
        let result = client
            .attach_http_request("canary", &mut request, Some("operation-1"))
            .unwrap();
        assert_eq!(result.header_value(), "a.b.c");
        assert_eq!(request.headers()[HEADER_NAME], "a.b.c");
        worker.join().unwrap();

        let mut wrong_origin = HttpRequest::builder()
            .method("POST")
            .uri("https://other.example.test/v1/read")
            .header("content-type", "application/json")
            .body(b"{}".to_vec())
            .unwrap();
        assert_eq!(
            client
                .attach_http_request("canary", &mut wrong_origin, None)
                .err(),
            Some(Error::RequestInvalid)
        );
        assert!(!wrong_origin.headers().contains_key(HEADER_NAME));

        let mut pre_attested = HttpRequest::builder()
            .method("POST")
            .uri("https://canary.example.test/v1/read")
            .header("content-type", "application/json")
            .header(HEADER_NAME, "caller-controlled")
            .body(b"{}".to_vec())
            .unwrap();
        assert_eq!(
            client
                .attach_http_request("canary", &mut pre_attested, None)
                .err(),
            Some(Error::RequestInvalid)
        );
        assert!(!pre_attested.headers().contains_key(HEADER_NAME));

        let mismatched_idempotency = HttpRequest::builder()
            .method("POST")
            .uri("https://canary.example.test/v1/read")
            .header("content-type", "application/json")
            .header("idempotency-key", "operation-1")
            .body(b"{}".to_vec())
            .unwrap();
        assert_eq!(
            RequestBinding::from_http_request(&mismatched_idempotency, None).err(),
            Some(Error::RequestInvalid)
        );
    }

    #[test]
    fn principal_is_opt_in_and_validated() {
        let request = HttpRequest::builder()
            .method("POST")
            .uri("https://canary.example.test/mcp")
            .header("content-type", "application/json")
            .body(b"{}".to_vec())
            .unwrap();
        let binding = RequestBinding::from_http_request(&request, None).unwrap();
        let authorization = AuthorizationRequest::new(
            "synthetic.request.attestation".into(),
            binding,
            Capability::session("canary.read", serde_json::json!({"resource": "status"})),
            OperationMetadata::default(),
        )
        .unwrap();
        let plain = serde_json::to_value(&authorization).unwrap();
        assert!(plain.get("include_principal").is_none());
        let opted = serde_json::to_value(authorization.with_principal()).unwrap();
        assert_eq!(opted["include_principal"], true);

        let allow = |principal: serde_json::Value| {
            serde_json::json!({
                "version": AUTHORIZATION_VERSION, "allowed": true, "grant_id": "grant-1",
                "scope": "agent", "expires_at": null, "retry": false, "principal": principal,
            })
        };
        let valid = allow(serde_json::json!({
            "agent_id": "ilekun.clover-laptop", "runtime_id": "ilekun",
            "session_fingerprint": "fingerprint", "relay_id": "ilekun",
        }));
        let decoded =
            AuthorizationResponse::from_json(&serde_json::to_vec(&valid).unwrap()).unwrap();
        assert_eq!(
            decoded.principal.unwrap().agent_id,
            "ilekun.clover-laptop".to_owned()
        );
        for agent in ["Fossil", "ilekun.a.b", "ilekun.", "ilekun.clover_laptop"] {
            let invalid = allow(serde_json::json!({
                "agent_id": agent, "runtime_id": "ilekun", "session_fingerprint": "f",
            }));
            assert!(
                AuthorizationResponse::from_json(&serde_json::to_vec(&invalid).unwrap()).is_err()
            );
        }
        let deny = serde_json::json!({
            "version": AUTHORIZATION_VERSION, "allowed": false, "expires_at": null,
            "reason": "no_matching_grant", "retry": false,
            "principal": {"agent_id": "fossil", "runtime_id": "agent-host", "session_fingerprint": "f"},
        });
        assert!(AuthorizationResponse::from_json(&serde_json::to_vec(&deny).unwrap()).is_err());
    }

    #[test]
    fn forwards_relayed_attestations_up_to_32_kib() {
        let request = HttpRequest::builder()
            .method("POST")
            .uri("https://canary.example.test/mcp")
            .header("content-type", "application/json")
            .body(b"{}".to_vec())
            .unwrap();
        let binding = RequestBinding::from_http_request(&request, None).unwrap();
        let build = |length: usize| {
            AuthorizationRequest::new(
                "a".repeat(length),
                binding.clone(),
                Capability::session("canary.read", serde_json::json!({"resource": "status"})),
                OperationMetadata::default(),
            )
        };
        let relayed = build(20 * 1024).unwrap();
        let encoded = serde_json::to_vec(&relayed).unwrap();
        assert!(AuthorizationRequest::from_json(&encoded).is_ok());
        assert!(build(MAXIMUM_FORWARDED_ATTESTATION_BYTES).is_ok());
        assert!(build(MAXIMUM_FORWARDED_ATTESTATION_BYTES + 1).is_err());
    }

    #[test]
    fn constructs_strict_observed_bindings_and_authorization_requests() {
        let request = HttpRequest::builder()
            .method("POST")
            .uri("https://canary.example.test/v1/read?format=json")
            .header("content-type", "application/json")
            .body(b"{}".to_vec())
            .unwrap();
        let binding = RequestBinding::from_http_request(&request, None).unwrap();
        assert_eq!(binding.path_query, "/v1/read?format=json");
        assert_eq!(
            binding.body_sha256,
            "RBNvo1WzZ4oRRq0W9-hknpT7T8If536DEMBg9hyq_4o"
        );
        let authorization = AuthorizationRequest::new(
            "synthetic.request.attestation".into(),
            binding,
            Capability::session("canary.read", serde_json::json!({"resource": "status"})),
            OperationMetadata::default(),
        )
        .unwrap();
        let encoded = serde_json::to_vec(&authorization).unwrap();
        let decoded = AuthorizationRequest::from_json(&encoded).unwrap();
        assert_eq!(decoded.version, AUTHORIZATION_VERSION);
        assert_eq!(decoded.capability.scope, Scope::Session);
        assert!(decoded.response_detail.is_none());
        let wire: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(wire["capability"]["scope"], "session");
        assert!(wire.get("response_detail").is_none());
        let detailed: serde_json::Value =
            serde_json::to_value(authorization.clone().with_coverage_detail()).unwrap();
        assert_eq!(detailed["response_detail"], "coverage");

        let mut changed: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        changed["observed_request"]["body_sha256"] = serde_json::json!("not-a-digest");
        assert_eq!(
            AuthorizationRequest::from_json(&serde_json::to_vec(&changed).unwrap()).err(),
            Some(Error::RequestInvalid)
        );
    }

    #[test]
    fn parses_authority_responses_without_exposing_credentials() {
        let allowed = br#"{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"agent","expires_at":null,"reason":"","correlation_id":"correlation-1","retry":false}"#;
        let response = AuthorizationResponse::from_json(allowed).unwrap();
        assert!(response.allowed);
        assert_eq!(response.grant_id, "grant-1");
        assert!(response.covered_by.is_none() && response.standing.is_none());

        let lease = br#"{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"session","expires_at":1787883600,"correlation_id":"correlation-1","retry":false,"covered_by":"session","standing":false,"overridden":true}"#;
        let response = AuthorizationResponse::from_json(lease).unwrap();
        assert_eq!(response.covered_by, Some(Scope::Session));
        assert_eq!(response.standing, Some(false));
        assert_eq!(response.overridden, Some(true));
        let denied = br#"{"version":"nebartva.request-authorization.v1","allowed":false,"scope":"session","expires_at":null,"reason":"no_matching_grant","correlation_id":"correlation-1","retry":false,"standing":false,"overridden":false}"#;
        assert!(!AuthorizationResponse::from_json(denied).unwrap().allowed);
        for inconsistent in [
            &br#"{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"session","expires_at":1,"correlation_id":"c","retry":false,"covered_by":"agent","standing":false,"overridden":false}"#[..],
            br#"{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"agent","expires_at":1,"correlation_id":"c","retry":false,"covered_by":"agent","standing":true,"overridden":false}"#,
            br#"{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"agent","expires_at":null,"correlation_id":"c","retry":false,"covered_by":"agent"}"#,
            br#"{"version":"nebartva.request-authorization.v1","allowed":false,"expires_at":null,"reason":"no_matching_grant","correlation_id":"c","retry":false,"covered_by":"agent","standing":false,"overridden":false}"#,
        ] {
            assert_eq!(
                AuthorizationResponse::from_json(inconsistent).err(),
                Some(Error::AuthorityResponseInvalid)
            );
        }

        let invalid = br#"{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"","scope":"agent","expires_at":null,"reason":"","correlation_id":"secret-correlation","retry":false}"#;
        let error = match AuthorizationResponse::from_json(invalid) {
            Ok(_) => panic!("invalid authority response accepted"),
            Err(error) => error,
        };
        assert_eq!(error, Error::AuthorityResponseInvalid);
        assert!(!error.to_string().contains("secret-correlation"));
    }

    #[test]
    fn consumes_go_contract_fixtures_strictly() {
        let attestation = RequestAttestationClaims::from_json(include_bytes!(
            "../tests/fixtures/request-attestation.json"
        ))
        .unwrap();
        assert_eq!(attestation.service_id, "canary");
        assert_eq!(attestation.request.path_query, "/mcp");
        let authorization = AuthorizationRequest::from_json(include_bytes!(
            "../tests/fixtures/request-authorization-request.json"
        ))
        .unwrap();
        assert_eq!(authorization.capability.scope, Scope::Session);
        assert!(authorization.response_detail.is_none());
        let detailed = AuthorizationRequest::from_json(include_bytes!(
            "../tests/fixtures/request-authorization-request-coverage.json"
        ))
        .unwrap();
        assert_eq!(detailed.capability.scope, Scope::Session);
        assert_eq!(detailed.response_detail, Some(ResponseDetail::Coverage));
        let allowed = AuthorizationResponse::from_json(include_bytes!(
            "../tests/fixtures/request-authorization-allow.json"
        ))
        .unwrap();
        assert!(allowed.allowed && allowed.covered_by.is_none());
        let covered = AuthorizationResponse::from_json(include_bytes!(
            "../tests/fixtures/request-authorization-allow-coverage.json"
        ))
        .unwrap();
        assert_eq!(covered.covered_by, Some(Scope::Agent));
        assert_eq!(covered.standing, Some(true));
        let unknown = br#"{"version":"nebartva.request-attestation.v1","extra":true}"#;
        assert_eq!(
            RequestAttestationClaims::from_json(unknown).err(),
            Some(Error::RequestInvalid)
        );
    }

    #[test]
    fn grant_status_path_accepts_only_bounded_unreserved_ids() {
        assert_eq!(
            grant_status_path("0123abcd").unwrap(),
            "/v1/grants/0123abcd"
        );
        for invalid in ["", "a/b", "a?b", "a b", "%2e", &"a".repeat(129)] {
            assert_eq!(grant_status_path(invalid), Err(Error::RequestInvalid));
        }
    }

    #[test]
    fn consumes_grant_status_fixtures_strictly() {
        let active = GrantStatus::from_json(
            include_bytes!("../tests/fixtures/grant-status-active.json"),
            "synthetic-grant-id",
        )
        .unwrap();
        assert!(active.active && active.expires_at.is_none());
        assert!(active.is_active_at(i64::MAX));
        let revoked = GrantStatus::from_json(
            include_bytes!("../tests/fixtures/grant-status-revoked.json"),
            "synthetic-grant-id",
        )
        .unwrap();
        assert!(!revoked.is_active_at(0));
        assert_eq!(revoked.revoked_at, Some(1787881200));

        let wrong_grant = GrantStatus::from_json(
            include_bytes!("../tests/fixtures/grant-status-active.json"),
            "another-grant",
        );
        assert_eq!(wrong_grant, Err(Error::AuthorityResponseInvalid));
        for invalid in [
            &br#"{"grant_id":"g","active":true,"expires_at":null,"revoked_at":5}"#[..],
            br#"{"grant_id":"g","active":true,"expires_at":null,"revoked_at":null,"x":1}"#,
            br#"{"grant_id":"g","active":true,"expires_at":null}"#,
            br#"{"grant_id":"g","active":"yes","expires_at":null,"revoked_at":null}"#,
        ] {
            assert_eq!(
                GrantStatus::from_json(invalid, "g"),
                Err(Error::AuthorityResponseInvalid)
            );
        }
    }

    #[test]
    fn grant_status_expiry_fails_closed() {
        let status = GrantStatus {
            grant_id: "g".into(),
            active: true,
            expires_at: Some(100),
            revoked_at: None,
        };
        assert!(status.is_active_at(99));
        assert!(!status.is_active_at(100));
    }

    #[test]
    fn consumes_revocation_notification_fixture_strictly() {
        let notification = RevocationNotification::from_json(include_bytes!(
            "../tests/fixtures/grant-revocation-notification.json"
        ))
        .unwrap();
        assert_eq!(notification.grant_id, "synthetic-grant-id");
        assert_eq!(notification.reason, "standing_release_approved");
        let long_reason = format!(
            r#"{{"grant_id":"g","revoked_at":1,"reason":"{}"}}"#,
            "r".repeat(501)
        );
        for invalid in [
            br#"{"grant_id":"g","revoked_at":1,"reason":"x","extra":1}"#.to_vec(),
            br#"{"grant_id":"","revoked_at":1,"reason":"x"}"#.to_vec(),
            br#"{"grant_id":"g","revoked_at":0,"reason":"x"}"#.to_vec(),
            long_reason.into_bytes(),
        ] {
            assert_eq!(
                RevocationNotification::from_json(&invalid),
                Err(Error::AuthorityResponseInvalid)
            );
        }
    }

    #[test]
    fn callback_authorization_requires_the_exact_bearer_token() {
        let token = "validation-token-with-at-least-32-bytes";
        assert!(callback_authorized(&format!("Bearer {token}"), token));
        assert!(!callback_authorized(&format!("bearer {token}"), token));
        assert!(!callback_authorized(token, token));
        assert!(!callback_authorized("Bearer other", token));
        assert!(!callback_authorized("Bearer ", ""));
    }
}
