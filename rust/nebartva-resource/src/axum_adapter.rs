//! The axum 0.8 adapter: a tower layer that verifies agent requests and a
//! router that serves the grant callbacks.

// axum rejections are `Response` values; boxing them would only make the
// resolver signature awkward for service code.
#![allow(clippy::result_large_err)]

use std::convert::Infallible;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::body::Body;
use axum::extract::{FromRequestParts, OriginalUri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use bytes::Bytes;
use http::request::Parts;
use http::{HeaderValue, Request, StatusCode, header};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use serde_json::{Value, json};

use crate::authorizer::{Authorizer, Mode, Verified, VerifyOptions};
use crate::callback::{
    CallbackResponse, MAX_REVOCATION_BODY_BYTES, MAX_VALIDATION_BODY_BYTES, REVOCATIONS_PATH,
    RevocationHook, VALIDATE_PATH, ValidationPolicy, check_callback, handle_revocation,
    handle_validation,
};
use crate::capability::{Capability, DecisionPolicy};
use crate::config::ResourceConfig;
use crate::discovery::{DiscoveryOptions, JsonRpcCall};
use crate::error::{ErrorCategory, ResourceError};
use crate::facts::{BodyDigest, DigestVerifier, RequestFacts, target_of};
use crate::transport::BoxFuture;

/// The default per-route body buffering limit.
pub const DEFAULT_BODY_LIMIT: usize = 2 * 1024 * 1024;
/// The largest buffering limit (the authority's own request limit).
pub const MAX_BODY_LIMIT: usize = 16 * 1024 * 1024;

/// What a route needs from the authority for one request.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Route {
    /// The capability; `None` is the default `<service_id>.access` with
    /// discovery classification.
    pub capability: Option<Capability>,
    /// Local refinements applied after an allow.
    pub policy: DecisionPolicy,
    /// Forced endpoint selection.
    pub mode: Mode,
    /// Ask for `request_channel`.
    pub include_request_channel: bool,
    /// Ask for coverage detail.
    pub coverage_detail: bool,
    /// Ask for the raw session ID in the principal.
    pub include_session_id: bool,
    /// Ask for the verified principal on denials too.
    pub include_principal_on_denial: bool,
}

impl Route {
    /// The default route.
    pub fn new() -> Self {
        Self::default()
    }

    /// A route authorizing `capability`.
    pub fn capability(capability: Capability) -> Self {
        Self {
            capability: Some(capability),
            ..Self::default()
        }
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
}

/// Chooses each request's [`Route`] from its facts and its parsed JSON-RPC
/// call, so per-tool capabilities need no second body parse. Returning
/// `Err(response)` answers with that response without calling the authority
/// (for example a 400 for arguments that fail local validation).
///
/// Implemented for `Fn(&RequestFacts, Option<&JsonRpcCall>) -> Result<Route, Response>`.
pub trait RouteResolver: Send + Sync {
    /// Resolves one request.
    fn resolve(&self, facts: &RequestFacts, call: Option<&JsonRpcCall>) -> Result<Route, Response>;
}

impl<F> RouteResolver for F
where
    F: Fn(&RequestFacts, Option<&JsonRpcCall>) -> Result<Route, Response> + Send + Sync,
{
    fn resolve(&self, facts: &RequestFacts, call: Option<&JsonRpcCall>) -> Result<Route, Response> {
        self(facts, call)
    }
}

/// Renders verification failures.
pub trait DenialRenderer: Send + Sync {
    /// Renders `error` for a request whose body parsed as `call`, if it did.
    fn render(&self, error: &ResourceError, call: Option<&JsonRpcCall>) -> Response;
}

/// The default renderer: the error's status and its JSON body.
#[derive(Clone, Copy, Debug, Default)]
pub struct JsonDenialRenderer;

impl DenialRenderer for JsonDenialRenderer {
    fn render(&self, error: &ResourceError, _call: Option<&JsonRpcCall>) -> Response {
        error_response(error)
    }
}

/// Renders denials of JSON-RPC calls that carry an `id` (including a null
/// one) as JSON-RPC error objects: `code`, `message` (the category), and
/// `data` (the default error body). A notification or a body that is not
/// one call gets the default JSON body.
#[derive(Clone, Copy, Debug)]
pub struct JsonRpcDenialRenderer {
    /// The JSON-RPC error code. Default `-32001`.
    pub code: i64,
    /// An HTTP status that replaces the denial's own (for example 200 for
    /// clients that drop non-2xx bodies). Default: the denial's status.
    pub http_status: Option<StatusCode>,
}

impl Default for JsonRpcDenialRenderer {
    fn default() -> Self {
        Self {
            code: -32001,
            http_status: None,
        }
    }
}

impl DenialRenderer for JsonRpcDenialRenderer {
    fn render(&self, error: &ResourceError, call: Option<&JsonRpcCall>) -> Response {
        into_response(crate::error::render_jsonrpc(
            error,
            call,
            self.code,
            self.http_status,
        ))
    }
}

fn into_response(rendered: crate::error::RenderedError) -> Response {
    let mut response = (rendered.status, rendered.body.to_string()).into_response();
    response.headers_mut().extend(rendered.headers);
    response
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The error's status and default JSON body.
pub fn error_response(error: &ResourceError) -> Response {
    into_response(crate::error::render_json(error))
}

impl IntoResponse for ResourceError {
    fn into_response(self) -> Response {
        error_response(&self)
    }
}

#[derive(Clone)]
struct LayerState {
    authorizer: Arc<Authorizer>,
    body_limit: usize,
    discovery: DiscoveryOptions,
    resolver: Option<Arc<dyn RouteResolver>>,
    renderer: Arc<dyn DenialRenderer>,
    reject_other_credentials: bool,
    mount_prefix: Option<String>,
}

/// A tower layer that verifies every request before the inner service runs.
///
/// It buffers the body up to the limit (413 above it, 400 if the client
/// disconnects), builds [`RequestFacts`] from the original URI, resolves the
/// route, calls [`Authorizer::verify`], replays the body to the inner
/// service, and exposes [`Verified`] as a request extension and extractor.
///
/// ```no_run
/// use std::sync::Arc;
/// use axum::{Router, routing::post};
/// use nebartva_resource::{Authorizer, ResourceConfig, Verified};
/// use nebartva_resource::axum::NebartvaLayer;
///
/// # fn config() -> ResourceConfig { unimplemented!() }
/// let authorizer = Arc::new(Authorizer::new(config()).unwrap());
/// let app: Router = Router::new()
///     .route("/mcp", post(|verified: Verified| async move { verified.agent_id().to_owned() }))
///     .layer(NebartvaLayer::new(authorizer));
/// ```
#[derive(Clone)]
pub struct NebartvaLayer {
    state: Arc<LayerState>,
}

impl NebartvaLayer {
    /// A layer with the default route, discovery, limit, and renderer.
    pub fn new(authorizer: Arc<Authorizer>) -> Self {
        Self {
            state: Arc::new(LayerState {
                authorizer,
                body_limit: DEFAULT_BODY_LIMIT,
                discovery: DiscoveryOptions::default(),
                resolver: None,
                renderer: Arc::new(JsonDenialRenderer),
                reject_other_credentials: false,
                mount_prefix: None,
            }),
        }
    }

    fn update(self, change: impl FnOnce(&mut LayerState)) -> Self {
        let mut state = Arc::unwrap_or_clone(self.state);
        change(&mut state);
        Self {
            state: Arc::new(state),
        }
    }

    /// Names the prefix the routed router is mounted under, for example
    /// `/ops` when it serves `/ops/mcp` while its own routes are written as
    /// `/mcp`. MCP-ness and discovery then classify on the stripped path, as
    /// the mounted router sees it, while the attestation still binds the
    /// received target. An axum `nest` derives the prefix itself from the
    /// original URI, so this is for a prefix axum does not report (a route
    /// path written out in full, a proxy that rewrites). Deployment
    /// configuration: never take it from a client header such as
    /// `X-Forwarded-Prefix`.
    #[must_use]
    pub fn mount_prefix(self, mount_prefix: impl Into<String>) -> Self {
        self.update(|state| state.mount_prefix = Some(mount_prefix.into()))
    }

    /// Sets the body buffering limit, at most 16 MiB.
    ///
    /// # Panics
    ///
    /// Above 16 MiB: a wiring error refused when the layer is built, as
    /// every package refuses it.
    #[must_use]
    pub fn body_limit(self, limit: usize) -> Self {
        assert!(
            limit <= MAX_BODY_LIMIT,
            "nebartva-resource: the body limit is at most 16 MiB"
        );
        self.update(|state| state.body_limit = limit)
    }

    /// Sets the discovery options.
    #[must_use]
    pub fn discovery(self, discovery: DiscoveryOptions) -> Self {
        self.update(|state| state.discovery = discovery)
    }

    /// Sets the route resolver.
    #[must_use]
    pub fn resolver(self, resolver: impl RouteResolver + 'static) -> Self {
        let resolver: Arc<dyn RouteResolver> = Arc::new(resolver);
        self.update(|state| state.resolver = Some(resolver))
    }

    /// Sets the denial renderer.
    #[must_use]
    pub fn renderer(self, renderer: impl DenialRenderer + 'static) -> Self {
        let renderer: Arc<dyn DenialRenderer> = Arc::new(renderer);
        self.update(|state| state.renderer = renderer)
    }

    /// Refuses an `Authorization`, `Cookie`, or `Agent-Session` header
    /// alongside the attestation (401 `headers_invalid`).
    #[must_use]
    pub fn reject_other_credentials(self, reject: bool) -> Self {
        self.update(|state| state.reject_other_credentials = reject)
    }
}

impl<S> tower_layer::Layer<S> for NebartvaLayer {
    type Service = NebartvaService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        NebartvaService {
            inner,
            state: self.state.clone(),
        }
    }
}

/// The service produced by [`NebartvaLayer`].
#[derive(Clone)]
pub struct NebartvaService<S> {
    inner: S,
    state: Arc<LayerState>,
}

impl<S> tower_service::Service<Request<Body>> for NebartvaService<S>
where
    S: tower_service::Service<Request<Body>, Response = Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Response, Infallible>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let state = self.state.clone();
        Box::pin(async move {
            match verify_request(&state, request).await {
                Ok(request) => inner.call(request).await,
                Err(response) => Ok(response),
            }
        })
    }
}

/// The prefix axum `nest` removed, so a nested router is classified on the path
/// its own routes are written as. `None` when the two paths do not relate that
/// way, which leaves the received path in charge.
///
/// Normally the stripped path is a literal suffix of the original at a segment
/// boundary: `/ops/mcp` with `/mcp` left names `/ops`. The mount root is the
/// exception worth spelling out - a nested router's root route is written `/`,
/// and axum hands the handler that synthetic `/` rather than the empty string
/// or the mounted path, so `/ops` with `/` left also names `/ops`. Reading it
/// as a plain suffix there finds no boundary and would classify the request on
/// the external path, losing grant-free discovery for a server whose MCP
/// endpoint is its router root.
fn nested_prefix(original: &str, stripped: &str) -> Option<String> {
    if original == stripped || stripped.is_empty() {
        return None;
    }
    if stripped == "/" {
        return original
            .trim_end_matches('/')
            .strip_prefix('/')
            .filter(|prefix| !prefix.is_empty())
            .map(|prefix| format!("/{prefix}"));
    }
    let cut = original.len().checked_sub(stripped.len())?;
    if cut == 0 || !original.ends_with(stripped) || original.as_bytes()[cut] != b'/' {
        return None;
    }
    original.get(..cut).map(str::to_owned)
}

async fn read_body(body: Body, limit: usize) -> Result<Bytes, ResourceError> {
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(error) if error.downcast_ref::<LengthLimitError>().is_some() => {
            Err(ErrorCategory::RequestTooLarge.into())
        }
        Err(_) => Err(ErrorCategory::RequestIncomplete.into()),
    }
}

async fn verify_request(
    state: &LayerState,
    request: Request<Body>,
) -> Result<Request<Body>, Response> {
    let (mut parts, body) = request.into_parts();
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|length| length > state.body_limit as u64) {
        return Err(state
            .renderer
            .render(&ErrorCategory::RequestTooLarge.into(), None));
    }
    let body = read_body(body, state.body_limit)
        .await
        .map_err(|error| state.renderer.render(&error, None))?;
    let target = match parts.extensions.get::<OriginalUri>() {
        Some(OriginalUri(uri)) => target_of(uri),
        None => target_of(&parts.uri),
    };
    let derived = match parts.extensions.get::<OriginalUri>() {
        Some(OriginalUri(original)) => nested_prefix(original.path(), parts.uri.path()),
        None => None,
    };
    let mut facts = RequestFacts::new(
        parts.method.clone(),
        target,
        parts.headers.clone(),
        body.clone(),
    );
    if let Some(prefix) = state.mount_prefix.as_deref().or(derived.as_deref()) {
        facts = facts.with_mount_prefix(prefix);
    }
    let call = facts.json_rpc();
    let route = match &state.resolver {
        Some(resolver) => resolver.resolve(&facts, call.as_ref())?,
        None => Route::default(),
    };
    let options = VerifyOptions {
        capability: route.capability,
        policy: route.policy,
        mode: route.mode,
        discovery: state.discovery.clone(),
        include_request_channel: route.include_request_channel,
        coverage_detail: route.coverage_detail,
        include_session_id: route.include_session_id,
        include_principal_on_denial: route.include_principal_on_denial,
        attestation: None,
        reject_other_credentials: state.reject_other_credentials,
    };
    let verified = state
        .authorizer
        .verify(&facts, &options)
        .await
        .map_err(|error| state.renderer.render(&error, call.as_ref()))?;
    parts.extensions.insert(verified);
    Ok(Request::from_parts(parts, Body::from(body)))
}

impl<S: Send + Sync> FromRequestParts<S> for Verified {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Verified>().cloned().ok_or_else(|| {
            json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "nebartva_layer_missing"}),
            )
        })
    }
}

fn callback_response(response: CallbackResponse) -> Response {
    let mut rendered = match response.body {
        Some(body) => json_response(response.status, &body),
        None => response.status.into_response(),
    };
    for (name, value) in &response.headers {
        rendered.headers_mut().insert(name, value.clone());
    }
    rendered
}

async fn read_callback_body(body: Body, limit: usize) -> Result<Bytes, Response> {
    match Limited::new(body, limit + 1).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(error) if error.downcast_ref::<LengthLimitError>().is_some() => {
            // One byte over the limit is enough for the handler to answer 413.
            Ok(Bytes::from(vec![b' '; limit + 1]))
        }
        Err(_) => Err(error_response(&ErrorCategory::RequestIncomplete.into())),
    }
}

/// Serves one validation callback (for mounting at a custom path, such as a
/// legacy route). The credential is checked before the body is read.
pub async fn serve_validation(
    config: &ResourceConfig,
    policy: &dyn ValidationPolicy,
    request: Request<Body>,
) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method != http::Method::POST {
        return callback_response(CallbackResponse::error(
            &ErrorCategory::MethodNotAllowed.into(),
        ));
    }
    if let Err(error) = check_callback(config, &parts.headers) {
        return error_response(&error);
    }
    let body = match read_callback_body(body, MAX_VALIDATION_BODY_BYTES).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    callback_response(handle_validation(config, policy, &parts.method, &parts.headers, &body).await)
}

/// Serves one revocation callback. The credential is checked before the
/// body is read.
pub async fn serve_revocation(
    config: &ResourceConfig,
    hook: Option<&RevocationHook>,
    request: Request<Body>,
) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method != http::Method::POST {
        return callback_response(CallbackResponse::error(
            &ErrorCategory::MethodNotAllowed.into(),
        ));
    }
    if let Err(error) = check_callback(config, &parts.headers) {
        return error_response(&error);
    }
    let body = match read_callback_body(body, MAX_REVOCATION_BODY_BYTES).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    callback_response(
        handle_revocation(config, hook, &parts.method, &parts.headers, &body)
            .await
            .0,
    )
}

/// A router serving `POST /.well-known/nebartva/validate` with `policy` and
/// `POST /.well-known/nebartva/revocations` with the optional hook. Merge it
/// into the service's router outside the [`NebartvaLayer`].
pub fn callback_router<S>(
    config: Arc<ResourceConfig>,
    policy: Arc<dyn ValidationPolicy>,
    hook: Option<RevocationHook>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let validate_config = config.clone();
    Router::new()
        .route(
            VALIDATE_PATH,
            any(move |request: Request<Body>| {
                let config = validate_config.clone();
                let policy = policy.clone();
                async move { serve_validation(&config, policy.as_ref(), request).await }
            }),
        )
        .route(
            REVOCATIONS_PATH,
            any(move |request: Request<Body>| {
                let config = config.clone();
                let hook = hook.clone();
                async move { serve_revocation(&config, hook.as_ref(), request).await }
            }),
        )
}

/// A request body checked against a precomputed digest the service already
/// trusts. Data passes through unchanged; when the inner body ends, a
/// difference from the digest is a final error frame carrying a
/// [`ResourceError`] with category `body_digest_mismatch` (downcast the
/// boxed error). Consume to the end before any effect.
pub struct VerifiedBody<B = Body> {
    inner: B,
    verifier: Option<DigestVerifier>,
}

/// The error of a [`VerifiedBody`]: the inner body's error or a
/// [`ResourceError`] (`body_digest_mismatch`).
pub type VerifiedBodyError = axum::BoxError;

impl<B> VerifiedBody<B> {
    /// Wraps `inner`, which must hash to `expected`.
    pub fn new(inner: B, expected: BodyDigest) -> Self {
        Self {
            inner,
            verifier: Some(DigestVerifier::new(expected)),
        }
    }
}

impl<B> http_body::Body for VerifiedBody<B>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<axum::BoxError>,
{
    type Data = Bytes;
    type Error = VerifiedBodyError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        match std::pin::Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(data), Some(verifier)) = (frame.data_ref(), this.verifier.as_mut()) {
                    verifier.update(data);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.verifier = None;
                Poll::Ready(Some(Err(error.into())))
            }
            Poll::Ready(None) => match this.verifier.take().map(DigestVerifier::finish) {
                Some(Err(error)) => Poll::Ready(Some(Err(Box::new(error)))),
                _ => Poll::Ready(None),
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.verifier.is_none() && self.inner.is_end_stream()
    }
}
