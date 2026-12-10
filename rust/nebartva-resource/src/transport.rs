//! The HTTP transport to the authority.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use http::{Method, StatusCode};

use crate::config::SecretToken;

/// A boxed, sendable future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One request to the authority.
#[derive(Clone)]
pub struct TransportRequest {
    /// `POST` for decisions, `GET` for grant status.
    pub method: Method,
    /// The absolute endpoint URL.
    pub url: String,
    /// The service token, sent as `Authorization: Bearer <token>`.
    pub bearer: SecretToken,
    /// The JSON body, sent with `content-type: application/json`.
    pub body: Option<Bytes>,
    /// The largest answer body accepted. A transport stops reading after
    /// `max_response_bytes + 1` bytes and returns what it read.
    pub max_response_bytes: usize,
}

impl fmt::Debug for TransportRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

/// The authority's answer as received.
#[derive(Clone, Debug)]
pub struct TransportResponse {
    /// The HTTP status. Redirects are returned, never followed.
    pub status: StatusCode,
    /// The body, at most `max_response_bytes + 1` bytes.
    pub body: Bytes,
}

/// A transport failure. It carries no request or response content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportError;

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("authority transport failed")
    }
}

impl std::error::Error for TransportError {}

/// How the [`Authorizer`](crate::Authorizer) reaches the authority. The
/// default is [`ReqwestTransport`]; tests inject a fake. An implementation
/// must verify TLS, follow no redirects, and send the bearer token only to
/// the given URL. The authorizer enforces the total timeout around it.
pub trait Transport: Send + Sync {
    /// Sends one request.
    fn send(
        &self,
        request: TransportRequest,
    ) -> BoxFuture<'_, Result<TransportResponse, TransportError>>;
}

/// The reqwest (rustls) transport: it trusts exactly the pinned Mozilla roots
/// ([`TRUST_ROOTS_PEM`](crate::TRUST_ROOTS_PEM)), never the platform's
/// store, follows no redirects, is HTTPS only, and enforces the configured
/// timeout as a total deadline.
#[cfg(feature = "reqwest")]
#[derive(Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
}

#[cfg(feature = "reqwest")]
impl ReqwestTransport {
    /// A transport whose requests time out after `timeout` in total.
    pub fn new(timeout: std::time::Duration) -> Result<Self, TransportError> {
        Self::builder(timeout)?
            .build()
            .map(|client| Self { client })
            .map_err(|_| TransportError)
    }

    /// A transport that also trusts the root certificates in `pem` (a PEM
    /// bundle such as `ca_file`), added to the pinned roots. It keeps
    /// every other rule: no redirects, HTTPS only, a bounded body read, and
    /// `timeout` as a total deadline. An invalid bundle is an error.
    pub fn with_root_certificates(
        timeout: std::time::Duration,
        pem: &[u8],
    ) -> Result<Self, TransportError> {
        let certificates =
            reqwest::Certificate::from_pem_bundle(pem).map_err(|_| TransportError)?;
        if certificates.is_empty() {
            return Err(TransportError);
        }
        let mut builder = Self::builder(timeout)?;
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
        builder
            .build()
            .map(|client| Self { client })
            .map_err(|_| TransportError)
    }

    fn builder(timeout: std::time::Duration) -> Result<reqwest::ClientBuilder, TransportError> {
        let roots = reqwest::Certificate::from_pem_bundle(crate::TRUST_ROOTS_PEM.as_bytes())
            .map_err(|_| TransportError)?;
        let mut builder = reqwest::Client::builder()
            .tls_built_in_root_certs(false)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .timeout(timeout);
        for root in roots {
            builder = builder.add_root_certificate(root);
        }
        Ok(builder)
    }
}

#[cfg(feature = "reqwest")]
impl Transport for ReqwestTransport {
    fn send(
        &self,
        request: TransportRequest,
    ) -> BoxFuture<'_, Result<TransportResponse, TransportError>> {
        Box::pin(async move {
            let mut builder = self
                .client
                .request(request.method, &request.url)
                .header(
                    http::header::AUTHORIZATION,
                    format!("Bearer {}", request.bearer.expose()),
                )
                .header(http::header::ACCEPT, "application/json");
            if let Some(body) = request.body {
                builder = builder
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(body);
            }
            let mut response = builder.send().await.map_err(|_| TransportError)?;
            let status = response.status();
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| TransportError)? {
                let room = request.max_response_bytes + 1 - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
                if body.len() > request.max_response_bytes {
                    break;
                }
            }
            Ok(TransportResponse {
                status,
                body: Bytes::from(body),
            })
        })
    }
}
