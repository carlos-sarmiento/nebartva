//! Framework-neutral request facts and the observed request sent to the
//! authority.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{HeaderMap, Method};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{ErrorCategory, ResourceError};
use crate::grammar;

/// The request header that carries the attestation.
pub const ATTESTATION_HEADER: &str = "nebartva-request";
/// The largest attestation accepted (the contract requires at least 32 KiB).
pub const MAX_ATTESTATION_BYTES: usize = 64 * 1024;

/// The unpadded base64url SHA-256 of a request body.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct BodyDigest(String);

impl BodyDigest {
    /// The digest of `body`.
    pub fn of(body: &[u8]) -> Self {
        Self(URL_SAFE_NO_PAD.encode(Sha256::digest(body)))
    }

    /// Parses a precomputed digest: the canonical unpadded base64url
    /// encoding of 32 bytes. Anything else is `request_invalid`.
    pub fn from_base64url(value: &str) -> Result<Self, ResourceError> {
        if grammar::is_digest(value) {
            Ok(Self(value.to_owned()))
        } else {
            Err(ErrorCategory::RequestInvalid.into())
        }
    }

    /// The digest as unpadded base64url.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BodyDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Hashes a body incrementally. A route that authorizes with a precomputed
/// [`BodyDigest`] checks the bytes it consumes with [`DigestVerifier`].
#[derive(Clone, Default)]
pub struct BodyHasher(Sha256);

impl BodyHasher {
    /// A hasher over zero bytes.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the next chunk.
    pub fn update(&mut self, chunk: &[u8]) {
        self.0.update(chunk);
    }

    /// The digest of every chunk added.
    pub fn finish(self) -> BodyDigest {
        BodyDigest(URL_SAFE_NO_PAD.encode(self.0.finalize()))
    }
}

/// The request body as the facts know it.
#[derive(Clone, Debug)]
pub enum RequestBody {
    /// The exact body bytes, buffered.
    Bytes(Bytes),
    /// A precomputed digest the service already trusts, for a streamed body.
    /// The caller must check the bytes it reads with [`DigestVerifier`].
    Digest(BodyDigest),
}

/// What the package needs to know about one received request.
///
/// `target` is the request target exactly as received: the raw path, then
/// `?` and the raw query when the query is non-empty. `path` is the decoded
/// path, used only for routing decisions such as discovery. Headers are
/// multi-valued and kept as received.
#[derive(Clone, Debug)]
pub struct RequestFacts {
    method: Method,
    target: String,
    path: String,
    mount_prefix: Option<String>,
    headers: HeaderMap,
    body: RequestBody,
}

impl RequestFacts {
    /// Facts for a buffered body. `target` is the raw request target; the
    /// routing path is its percent-decoded path.
    pub fn new(method: Method, target: impl Into<String>, headers: HeaderMap, body: Bytes) -> Self {
        Self::with_body(method, target.into(), headers, RequestBody::Bytes(body))
    }

    /// Facts for a streamed body authorized by a precomputed digest the
    /// service already trusts (never one read from the attestation). Check
    /// the consumed bytes with [`DigestVerifier`] before any effect.
    pub fn with_digest(
        method: Method,
        target: impl Into<String>,
        headers: HeaderMap,
        digest: BodyDigest,
    ) -> Self {
        Self::with_body(method, target.into(), headers, RequestBody::Digest(digest))
    }

    fn with_body(method: Method, target: String, headers: HeaderMap, body: RequestBody) -> Self {
        let target = normalize_target(&target);
        let raw_path = target.split('?').next().unwrap_or_default();
        let path = percent_decode(raw_path);
        Self {
            method,
            target,
            path,
            mount_prefix: None,
            headers,
            body,
        }
    }

    /// Facts for an `http::Request` with a buffered body. The target comes
    /// from the request URI's raw path and query.
    pub fn from_request(request: &http::Request<Bytes>) -> Self {
        Self::new(
            request.method().clone(),
            target_of(request.uri()),
            request.headers().clone(),
            request.body().clone(),
        )
    }

    /// Facts from request parts and the buffered body.
    pub fn from_parts(parts: &http::request::Parts, body: Bytes) -> Self {
        Self::new(
            parts.method.clone(),
            target_of(&parts.uri),
            parts.headers.clone(),
            body,
        )
    }

    /// Replaces the decoded routing path, for frameworks that already decoded it.
    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// The request method.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The raw request target.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The prefix the application is mounted under, when it is mounted under
    /// one. Deployment configuration, never a client header.
    #[must_use]
    pub fn with_mount_prefix(mut self, mount_prefix: impl Into<String>) -> Self {
        self.mount_prefix = Some(mount_prefix.into());
        self
    }

    /// The prefix the application is mounted under, when it is mounted under one.
    pub fn mount_prefix(&self) -> Option<&str> {
        self.mount_prefix.as_deref()
    }

    /// The decoded received path, mount prefix included.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// [`RequestFacts::path`] with [`RequestFacts::mount_prefix`] removed, as
    /// the application's own router sees it. MCP-ness and discovery classify here.
    pub fn routing_path(&self) -> String {
        routing_path(&self.path, self.mount_prefix.as_deref())
    }

    /// The received headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The body or its precomputed digest.
    pub fn body(&self) -> &RequestBody {
        &self.body
    }

    /// The buffered body bytes, if the facts carry them.
    pub fn body_bytes(&self) -> Option<&Bytes> {
        match &self.body {
            RequestBody::Bytes(bytes) => Some(bytes),
            RequestBody::Digest(_) => None,
        }
    }

    /// The body parsed as one JSON-RPC call, if it is one.
    pub fn json_rpc(&self) -> Option<crate::discovery::JsonRpcCall> {
        self.body_bytes()
            .and_then(|body| crate::discovery::JsonRpcCall::parse(body))
    }
}

/// `path` with the mount prefix the application is mounted under removed.
///
/// The rule is the same in every package: an absent, empty, or `/` prefix names
/// no mount and leaves `path` alone; otherwise the prefix is reduced to one
/// leading `/` with no trailing `/` - `path` equal to it routes to `/`, a `/`
/// after it strips the prefix, and anything else is a wiring mismatch that
/// leaves `path` unchanged rather than a client error, so `/opsmcp` under
/// prefix `/ops` routes as `/opsmcp`. The prefix is deployment configuration:
/// never pass one read from a client header such as `X-Forwarded-Prefix`.
#[must_use]
pub fn routing_path(path: &str, mount_prefix: Option<&str>) -> String {
    let Some(prefix) = mount_prefix.filter(|prefix| !prefix.is_empty() && *prefix != "/") else {
        return path.to_owned();
    };
    let prefix = format!("/{}", prefix.trim_matches('/'));
    if path == prefix {
        return "/".to_owned();
    }
    if path.starts_with(prefix.as_str()) && path.as_bytes().get(prefix.len()) == Some(&b'/') {
        return path[prefix.len()..].to_owned();
    }
    path.to_owned()
}

/// The raw target of a URI: path, then `?query` when the query is non-empty.
pub fn target_of(uri: &http::Uri) -> String {
    let path = uri.path();
    match uri.query() {
        Some(query) if !query.is_empty() => format!("{path}?{query}"),
        _ => path.to_owned(),
    }
}

fn normalize_target(target: &str) -> String {
    match target.split_once('?') {
        Some((path, "")) => path.to_owned(),
        _ => target.to_owned(),
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = |byte: u8| (byte as char).to_digit(16);
            if let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                out.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_owned())
}

/// The request binding the authority compares with the signed one.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ObservedRequest {
    /// The request method.
    pub method: String,
    /// The raw request target.
    pub path_query: String,
    /// `content-type` and `idempotency-key`, when present.
    pub headers: std::collections::BTreeMap<String, String>,
    /// The unpadded base64url SHA-256 of the body.
    pub body_sha256: String,
    /// The idempotency key, repeated from the header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

impl ObservedRequest {
    /// The observed request as JSON.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// The attestation, passed to the authority byte for byte. Its `Debug`
/// output is redacted; it is never decoded for identity.
#[derive(Clone, PartialEq, Eq)]
pub struct Attestation(String);

impl Attestation {
    /// The header value. Never log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Attestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED attestation]")
    }
}

/// Reads one header that may appear at most once, non-empty and unpadded.
fn single_header(headers: &HeaderMap, name: &str) -> Result<Option<String>, ResourceError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ErrorCategory::HeadersInvalid.into());
    }
    let text = value
        .to_str()
        .map_err(|_| ResourceError::new(ErrorCategory::HeadersInvalid))?;
    if text.is_empty() || text.trim_matches([' ', '\t']) != text {
        return Err(ErrorCategory::HeadersInvalid.into());
    }
    Ok(Some(text.to_owned()))
}

/// Extracts the attestation and builds the observed request. Pure: no
/// network, no clock.
///
/// A missing attestation is `attestation_required`; an empty, repeated,
/// padded, or oversized attestation, or a repeated, empty, or padded
/// `content-type` or `idempotency-key`, is `headers_invalid` (401). Then a
/// binding the authority would refuse is `request_invalid` (400): a method
/// that is not 1 to 16 capital letters, a target that is not 1 to 4096
/// visible ASCII characters starting with `/` (no `#`, `%` followed by two
/// hex digits), a selected header over 512 bytes, or an idempotency key
/// over 256 bytes.
pub fn observe(facts: &RequestFacts) -> Result<(Attestation, ObservedRequest), ResourceError> {
    observe_with(facts, None, false)
}

/// The credentials [`observe_with`] refuses alongside an attestation.
pub const OTHER_CREDENTIALS: [&str; 3] = ["authorization", "cookie", "agent-session"];

/// [`observe`] with an explicit attestation, which replaces the
/// `Nebartva-Request` header (then ignored), and the option to refuse an
/// `Authorization`, `Cookie`, or `Agent-Session` header alongside it. A
/// missing or empty attestation is `attestation_required`; then refused
/// credentials, or a padded, comma-joined, or over-64-KiB attestation, are
/// `headers_invalid` (401).
pub fn observe_with(
    facts: &RequestFacts,
    attestation: Option<&str>,
    reject_other_credentials: bool,
) -> Result<(Attestation, ObservedRequest), ResourceError> {
    let attestation = match attestation {
        Some("") => return Err(ErrorCategory::AttestationRequired.into()),
        Some(explicit) => explicit.to_owned(),
        None => single_header(&facts.headers, ATTESTATION_HEADER)?
            .ok_or_else(|| ResourceError::new(ErrorCategory::AttestationRequired))?,
    };
    if reject_other_credentials
        && OTHER_CREDENTIALS
            .iter()
            .any(|name| facts.headers.contains_key(*name))
    {
        return Err(ErrorCategory::HeadersInvalid.into());
    }
    if attestation.len() > MAX_ATTESTATION_BYTES
        || attestation.contains(',')
        || attestation.trim_matches([' ', '\t']) != attestation
    {
        return Err(ErrorCategory::HeadersInvalid.into());
    }
    let mut headers = std::collections::BTreeMap::new();
    for name in ["content-type", "idempotency-key"] {
        if let Some(value) = single_header(&facts.headers, name)? {
            headers.insert(name.to_owned(), value);
        }
    }
    // Local binding validation mirrors the authority's, after header checks.
    let method = facts.method.as_str();
    if !grammar::is_method(method)
        || !grammar::is_path_query(&facts.target)
        || headers.values().any(|value| value.len() > 512)
        || headers
            .get("idempotency-key")
            .is_some_and(|key| key.len() > 256)
    {
        return Err(ErrorCategory::RequestInvalid.into());
    }
    let body_sha256 = match &facts.body {
        RequestBody::Bytes(bytes) => BodyDigest::of(bytes),
        RequestBody::Digest(digest) => digest.clone(),
    };
    let idempotency_key = headers.get("idempotency-key").cloned();
    Ok((
        Attestation(attestation),
        ObservedRequest {
            method: facts.method.as_str().to_owned(),
            path_query: facts.target.clone(),
            headers,
            body_sha256: body_sha256.0,
            idempotency_key,
        },
    ))
}

/// Checks streamed bytes against a precomputed digest the service already
/// trusts. Feed every chunk the service consumes, in order, and call
/// [`DigestVerifier::finish`] before any effect: a difference is 400
/// `body_digest_mismatch`.
#[derive(Clone)]
pub struct DigestVerifier {
    expected: BodyDigest,
    hasher: BodyHasher,
}

impl DigestVerifier {
    /// A verifier for bytes that must hash to `expected`.
    pub fn new(expected: BodyDigest) -> Self {
        Self {
            expected,
            hasher: BodyHasher::new(),
        }
    }

    /// Adds the next consumed chunk.
    pub fn update(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
    }

    /// Whether every chunk added hashes to the expected digest.
    pub fn finish(self) -> Result<(), ResourceError> {
        if self.hasher.finish() == self.expected {
            Ok(())
        } else {
            Err(ErrorCategory::BodyDigestMismatch.into())
        }
    }
}

/// Checks a whole body against a precomputed digest (`body_digest_mismatch`).
pub fn check_body_digest(expected: &BodyDigest, body: &[u8]) -> Result<(), ResourceError> {
    let mut verifier = DigestVerifier::new(expected.clone());
    verifier.update(body);
    verifier.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_paths_for_routing_only() {
        let facts = RequestFacts::new(
            Method::GET,
            "/files/a%20b%2Fc.txt?x=%2B",
            HeaderMap::new(),
            Bytes::new(),
        );
        assert_eq!(facts.target(), "/files/a%20b%2Fc.txt?x=%2B");
        assert_eq!(facts.path(), "/files/a b/c.txt");
        assert_eq!(percent_decode("/a%2"), "/a%2");
        assert_eq!(percent_decode("/a%zz"), "/a%zz");
        assert_eq!(percent_decode("/%ff"), "/%ff");
    }

    #[test]
    fn empty_query_is_dropped() {
        let facts = RequestFacts::new(Method::GET, "/mcp?", HeaderMap::new(), Bytes::new());
        assert_eq!(facts.target(), "/mcp");
        let uri: http::Uri = "/mcp?".parse().unwrap();
        assert_eq!(target_of(&uri), "/mcp");
    }

    #[test]
    fn hasher_matches_one_shot_digest() {
        let mut hasher = BodyHasher::new();
        hasher.update(b"ab");
        hasher.update(b"c");
        assert_eq!(hasher.finish(), BodyDigest::of(b"abc"));
    }
}
