//! The axum adapter, callback router, policies, grant status, and timeouts,
//! against an in-process fake authority. Validation only: no real authority.

#![cfg(feature = "axum")]
// Route resolvers return axum `Response` rejections.
#![allow(clippy::result_large_err)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use nebartva_resource::axum::{JsonRpcDenialRenderer, NebartvaLayer, Route, callback_router};
use nebartva_resource::{
    ApprovalOption, Authorizer, BoxFuture, Canonicalizer, Capability, DecisionPolicy,
    DiscoveryOptions, ErrorCategory, GrantOption, GrantPolicy, GrantScope, HookError, JsonRpcCall,
    RejectionCode, RequestFacts, ResourceConfig, RevocationHook, ScopeRule, Transport,
    TransportError, TransportRequest, TransportResponse, ValidationRequest, ValidationResult,
    Verified, VerifyOptions, async_policy, grant_table_policy, routing_path,
    standing_access_policy,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const VALIDATION: &str = "synthetic-validation-token-0000000000000";

fn config() -> ResourceConfig {
    ResourceConfig::from_value(json!({
        "authority_url": "https://nebartva.example",
        "service_id": "example",
        "service_token": "synthetic-service-token-000000000000000",
        "validation_token": VALIDATION,
    }))
    .unwrap()
}

struct Fake {
    answer: Value,
    status: u16,
    delay: Option<Duration>,
    sent: Mutex<Vec<Value>>,
    urls: Mutex<Vec<String>>,
}

impl Fake {
    fn new(answer: Value) -> Arc<Self> {
        Arc::new(Self {
            answer,
            status: 200,
            delay: None,
            sent: Mutex::new(Vec::new()),
            urls: Mutex::new(Vec::new()),
        })
    }
}

impl Transport for Fake {
    fn send(
        &self,
        request: TransportRequest,
    ) -> BoxFuture<'_, Result<TransportResponse, TransportError>> {
        if let Some(body) = &request.body {
            self.sent
                .lock()
                .unwrap()
                .push(serde_json::from_slice(body).unwrap());
        }
        self.urls.lock().unwrap().push(request.url.clone());
        Box::pin(async move {
            if let Some(delay) = self.delay {
                tokio::time::sleep(delay).await;
            }
            Ok(TransportResponse {
                status: StatusCode::from_u16(self.status).unwrap(),
                body: Bytes::from(serde_json::to_vec(&self.answer).unwrap()),
            })
        })
    }
}

fn principal() -> Value {
    json!({"agent_id": "agent-a", "runtime_id": "agent-runtime", "session_fingerprint": "fp"})
}

fn allow(scope: &str, expires_at: Value) -> Value {
    json!({"version": "nebartva.request-authorization.v1", "allowed": true,
           "grant_id": "g-1", "scope": scope, "expires_at": expires_at, "retry": false,
           "principal": principal()})
}

fn deny() -> Value {
    json!({"version": "nebartva.request-authorization.v1", "allowed": false,
           "expires_at": null, "reason": "no_matching_grant", "retry": false})
}

fn authorizer(fake: Arc<Fake>) -> Arc<Authorizer> {
    Arc::new(Authorizer::with_transport(config(), fake).with_clock(|| Some(1_788_100_000)))
}

fn tool_call(name: &str, arguments: Value) -> String {
    json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
           "params": {"name": name, "arguments": arguments}})
    .to_string()
}

fn mcp_request(body: String) -> Request<Body> {
    Request::post("/mcp")
        .header("nebartva-request", "synthetic.request.attestation")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

async fn read(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

fn echo_app(layer: NebartvaLayer) -> Router {
    Router::new()
        .route(
            "/mcp",
            post(|verified: Verified, body: Bytes| async move {
                axum::Json(json!({
                    "agent": verified.agent_id(),
                    "grant": verified.authorization().map(|a| a.grant_id.clone()),
                    "body": String::from_utf8_lossy(&body),
                }))
            }),
        )
        .layer(layer)
}

#[tokio::test]
async fn layer_verifies_and_replays_the_body() {
    let fake = Fake::new(allow("agent", Value::Null));
    let app = echo_app(NebartvaLayer::new(authorizer(fake.clone())));
    let body = tool_call("read", json!({}));
    let (status, value) = read(app.oneshot(mcp_request(body.clone())).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["agent"], "agent-a");
    assert_eq!(value["grant"], "g-1");
    assert_eq!(value["body"], body);
    let sent = fake.sent.lock().unwrap();
    assert_eq!(sent[0]["capability"]["type"], "example.access");
    assert_eq!(sent[0]["observed_request"]["path_query"], "/mcp");
}

#[tokio::test]
async fn missing_attestation_is_401_without_calling_the_authority() {
    let fake = Fake::new(allow("agent", Value::Null));
    let app = echo_app(NebartvaLayer::new(authorizer(fake.clone())));
    let request = Request::post("/mcp").body(Body::from("{}")).unwrap();
    let (status, value) = read(app.oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(value, json!({"error": "attestation_required"}));
    assert!(fake.urls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn resolver_selects_capability_from_tool_arguments() {
    let fake = Fake::new(deny());
    let layer = NebartvaLayer::new(authorizer(fake.clone())).resolver(
        |_facts: &RequestFacts, call: Option<&JsonRpcCall>| {
            let vault = call
                .and_then(JsonRpcCall::tool_arguments)
                .and_then(|arguments| arguments.get("vault"))
                .and_then(Value::as_str)
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "vault required").into_response())?;
            Ok(Route::capability(
                Capability::new("example.read", json!({"vault": vault})).with_field_subset(),
            ))
        },
    );
    let app = echo_app(layer);
    let (status, value) = read(
        app.clone()
            .oneshot(mcp_request(tool_call("get", json!({"vault": "ops"}))))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        value,
        json!({"error": "grant_required", "service": "example", "type": "example.read",
               "payload": {"vault": "ops"}, "reason": "no_matching_grant"})
    );
    assert_eq!(
        fake.sent.lock().unwrap()[0]["capability"],
        json!({"type": "example.read", "payload": {"vault": "ops"}, "scope": "session",
               "allow_field_subset": true})
    );
    let (status, _) = read(
        app.oneshot(mcp_request(tool_call("get", json!({}))))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(fake.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn json_rpc_renderer_wraps_denials() {
    let fake = Fake::new(deny());
    let app =
        echo_app(NebartvaLayer::new(authorizer(fake)).renderer(JsonRpcDenialRenderer::default()));
    let (status, value) = read(
        app.oneshot(mcp_request(tool_call("read", json!({}))))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["jsonrpc"], "2.0");
    assert_eq!(value["id"], 7);
    assert_eq!(value["error"]["code"], -32001);
    assert_eq!(value["error"]["data"]["type"], "example.access");
}

#[tokio::test]
async fn policy_refusal_names_the_policy() {
    let fake = Fake::new(allow("agent", Value::Null));
    let layer = NebartvaLayer::new(authorizer(fake)).resolver(
        |_: &RequestFacts, _: Option<&JsonRpcCall>| {
            Ok(Route::new().policy(DecisionPolicy::none().require_session_scope()))
        },
    );
    let (status, value) = read(
        echo_app(layer)
            .oneshot(mcp_request(tool_call("read", json!({}))))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["reason"], "session_scope_required");
    assert!(value.get("policy").is_none());
}

#[tokio::test]
async fn body_over_the_limit_is_413() {
    let fake = Fake::new(allow("agent", Value::Null));
    let app = echo_app(NebartvaLayer::new(authorizer(fake.clone())).body_limit(16));
    let (status, value) = read(app.oneshot(mcp_request("x".repeat(17))).await.unwrap()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(value, json!({"error": "request_too_large"}));
    assert!(fake.urls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn other_credentials_can_be_rejected() {
    let fake = Fake::new(allow("agent", Value::Null));
    let app = echo_app(NebartvaLayer::new(authorizer(fake)).reject_other_credentials(true));
    let mut request = mcp_request(tool_call("read", json!({})));
    request
        .headers_mut()
        .insert("authorization", "Bearer other".parse().unwrap());
    let (status, value) = read(app.oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(value, json!({"error": "headers_invalid"}));
}

#[tokio::test]
async fn nested_routes_bind_the_original_target() {
    let fake = Fake::new(allow("agent", Value::Null));
    let inner = Router::new()
        .route(
            "/items",
            get(|verified: Verified| async move { verified.agent_id().to_owned() }),
        )
        .layer(NebartvaLayer::new(authorizer(fake.clone())));
    let app = Router::new().nest("/api", inner);
    let request = Request::get("/api/items?limit=2")
        .header("nebartva-request", "synthetic.request.attestation")
        .body(Body::empty())
        .unwrap();
    let (status, value) = read(app.oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(
        fake.sent.lock().unwrap()[0]["observed_request"]["path_query"],
        "/api/items?limit=2"
    );
}

#[tokio::test]
async fn discovery_authenticates() {
    let fake = Fake::new(json!({"version": "nebartva.request-authentication.v1",
        "authenticated": true, "agent_id": "agent-a", "expires_at": 1_788_100_030,
        "retry": false, "principal": principal()}));
    let app = echo_app(NebartvaLayer::new(authorizer(fake.clone())));
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
    let (status, value) = read(app.oneshot(mcp_request(body)).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["grant"], Value::Null);
    assert!(fake.urls.lock().unwrap()[0].ends_with("/v1/request-authenticate"));
}

#[tokio::test]
async fn a_nested_mcp_route_classifies_on_its_own_path() {
    let fake = Fake::new(json!({"version": "nebartva.request-authentication.v1",
        "authenticated": true, "agent_id": "agent-a", "expires_at": 1_788_100_030,
        "retry": false, "principal": principal()}));
    let inner = Router::new()
        .route(
            "/mcp",
            post(|verified: Verified| async move { verified.agent_id().to_owned() }),
        )
        .layer(NebartvaLayer::new(authorizer(fake.clone())));
    let app = Router::new().nest("/ops", inner);
    let request = Request::post("/ops/mcp?a=1&b=%2F")
        .header("nebartva-request", "synthetic.request.attestation")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string(),
        ))
        .unwrap();
    let (status, _) = read(app.oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(fake.urls.lock().unwrap()[0].ends_with("/v1/request-authenticate"));
    assert_eq!(
        fake.sent.lock().unwrap()[0]["observed_request"]["path_query"],
        "/ops/mcp?a=1&b=%2F"
    );
}

#[tokio::test]
async fn a_nested_mcp_route_refuses_a_service_identity() {
    let fake = Fake::new(json!({"version": "nebartva.request-authorization.v1",
        "allowed": true, "grant_id": "g-9", "scope": "agent", "expires_at": null,
        "retry": false, "principal": {"agent_id": "service.notes", "runtime_id": "service",
                                         "session_fingerprint": "fp"}}));
    let inner = Router::new()
        .route("/mcp", post(|| async { "reached" }))
        .layer(NebartvaLayer::new(authorizer(fake.clone())));
    let app = Router::new().nest("/ops", inner);
    let request = Request::post("/ops/mcp")
        .header("nebartva-request", "synthetic.request.attestation")
        .header("content-type", "application/json")
        .body(Body::from(tool_call("read", json!({}))))
        .unwrap();
    let (status, value) = read(app.oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(value["error"], "service_identity_http_only");
    // The authority allowed it; the package still refuses on the mounted MCP path.
    assert_eq!(fake.sent.lock().unwrap().len(), 1);
    assert!(fake.urls.lock().unwrap()[0].ends_with("/v1/request-authorize"));
}

#[tokio::test]
async fn an_explicit_mount_prefix_classifies_a_prefixed_route() {
    let fake = Fake::new(json!({"version": "nebartva.request-authorization.v1",
        "allowed": true, "grant_id": "g-9", "scope": "agent", "expires_at": null,
        "retry": false, "principal": {"agent_id": "service.notes", "runtime_id": "service",
                                         "session_fingerprint": "fp"}}));
    let app = Router::new()
        .route("/ops/mcp", post(|| async { "ok" }))
        .layer(NebartvaLayer::new(authorizer(fake.clone())).mount_prefix("/ops"));
    let request = Request::post("/ops/mcp")
        .header("nebartva-request", "synthetic.request.attestation")
        .header("content-type", "application/json")
        .body(Body::from(tool_call("read", json!({}))))
        .unwrap();
    let (status, _) = read(app.oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[test]
fn routing_path_implements_the_one_strip_rule() {
    let cases: &[(&str, Option<&str>, &str)] = &[
        ("/ops/mcp", Some("/ops"), "/mcp"),
        ("/ops/mcp/", Some("/ops"), "/mcp/"),
        ("/ops/mcp", Some("/ops/"), "/mcp"),
        ("/ops", Some("/ops"), "/"),
        ("/opsmcp", Some("/ops"), "/opsmcp"),
        ("/mcp", Some("/ops"), "/mcp"),
        ("/mcp", Some("/"), "/mcp"),
        ("/mcp", Some(""), "/mcp"),
        ("/mcp", None, "/mcp"),
        ("/ops/mcp", Some("ops"), "/mcp"),
        ("/", Some("/"), "/"),
    ];
    for (path, prefix, want) in cases {
        assert_eq!(
            &routing_path(path, *prefix),
            want,
            "{path} under {prefix:?}"
        );
    }
    let facts = RequestFacts::new(
        Method::POST,
        "/ops/mcp?a=1",
        HeaderMap::new(),
        Bytes::from(tool_call("read", json!({}))),
    )
    .with_path("/ops/mcp")
    .with_mount_prefix("/ops");
    assert_eq!(facts.routing_path(), "/mcp");
    assert_eq!(facts.path(), "/ops/mcp");
    assert_eq!(facts.target(), "/ops/mcp?a=1");
}

#[tokio::test]
async fn a_nested_root_mcp_route_is_classified_on_the_inner_path() {
    // The MCP endpoint is the nested router's own root route, so axum hands the
    // handler its synthetic "/" while OriginalUri keeps "/ops". Classification
    // must follow the inner path; the authority must still see the received one.
    let fake = Fake::new(json!({"version": "nebartva.request-authentication.v1",
        "authenticated": true, "agent_id": "agent-a", "expires_at": 1_788_100_030,
        "retry": false, "principal": principal()}));
    let inner = Router::new()
        .route(
            "/",
            post(|verified: Verified| async move { verified.agent_id().to_owned() }),
        )
        .layer(
            NebartvaLayer::new(authorizer(fake.clone()))
                .discovery(DiscoveryOptions::default().paths(["/"])),
        );
    let app = Router::new().nest("/ops", inner);
    let request = Request::post("/ops?a=1&b=%2F")
        .header("nebartva-request", "synthetic.request.attestation")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string(),
        ))
        .unwrap();
    let (status, _) = read(app.oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let urls = fake.urls.lock().unwrap();
    assert_eq!(urls.len(), 1);
    assert!(urls[0].ends_with("/v1/request-authenticate"), "{}", urls[0]);
    drop(urls);
    let sent = fake.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["observed_request"]["path_query"], "/ops?a=1&b=%2F");
}

#[tokio::test]
async fn a_nested_root_mcp_route_refuses_a_service_identity() {
    let fake = Fake::new(json!({"version": "nebartva.request-authorization.v1",
        "allowed": true, "grant_id": "g-9", "scope": "agent", "expires_at": null,
        "retry": false, "principal": {"agent_id": "service.notes", "runtime_id": "service",
                                         "session_fingerprint": "fp"}}));
    let inner = Router::new()
        .route("/", post(|| async { "reached" }))
        .layer(
            NebartvaLayer::new(authorizer(fake.clone()))
                .discovery(DiscoveryOptions::default().paths(["/"])),
        );
    let app = Router::new().nest("/ops", inner);
    let request = Request::post("/ops?x=1")
        .header("nebartva-request", "synthetic.request.attestation")
        .header("content-type", "application/json")
        .body(Body::from(tool_call("read", json!({}))))
        .unwrap();
    let (status, value) = read(app.oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(value["error"], "service_identity_http_only");
    let sent = fake.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["observed_request"]["path_query"], "/ops?x=1");
}

#[tokio::test]
async fn a_nested_root_route_outside_the_mcp_paths_stays_ordinary_http() {
    // Same synthetic "/", but the router's root is not an MCP path, so nothing
    // about the mount changes the ordinary authorization decision.
    let fake = Fake::new(allow("agent", Value::Null));
    let inner = Router::new()
        .route("/", post(|| async { "ok" }))
        .layer(NebartvaLayer::new(authorizer(fake.clone())));
    let app = Router::new().nest("/ops", inner);
    let request = Request::post("/ops?x=1")
        .header("nebartva-request", "synthetic.request.attestation")
        .header("content-type", "application/json")
        .body(Body::from(tool_call("read", json!({}))))
        .unwrap();
    let (status, _) = read(app.oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let sent = fake.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert!(fake.urls.lock().unwrap()[0].ends_with("/v1/request-authorize"));
    assert_eq!(sent[0]["observed_request"]["path_query"], "/ops?x=1");
}

#[tokio::test]
async fn a_top_level_root_route_is_not_read_as_a_mount() {
    // No nest at all: the handler's own "/" must not become a prefix.
    let fake = Fake::new(allow("agent", Value::Null));
    let app = Router::new()
        .route("/", post(|| async { "ok" }))
        .layer(NebartvaLayer::new(authorizer(fake.clone())));
    let request = Request::post("/?x=1")
        .header("nebartva-request", "synthetic.request.attestation")
        .header("content-type", "application/json")
        .body(Body::from(tool_call("read", json!({}))))
        .unwrap();
    let (status, _) = read(app.oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let sent = fake.sent.lock().unwrap();
    assert_eq!(sent[0]["observed_request"]["path_query"], "/?x=1");
}

#[tokio::test]
async fn slow_authority_times_out_as_503() {
    let fake = Arc::new(Fake {
        answer: allow("agent", Value::Null),
        status: 200,
        delay: Some(Duration::from_secs(60)),
        sent: Mutex::new(Vec::new()),
        urls: Mutex::new(Vec::new()),
    });
    let config = ResourceConfig::new(
        "https://nebartva.example",
        "example",
        "synthetic-service-token-000000000000000",
        VALIDATION,
        Duration::from_millis(50),
    )
    .unwrap();
    let authorizer = Authorizer::with_transport(config, fake);
    let facts = RequestFacts::from_request(
        &Request::post("/x")
            .header("nebartva-request", "a")
            .body(Bytes::new())
            .unwrap(),
    );
    let error = authorizer
        .verify(&facts, &VerifyOptions::new())
        .await
        .unwrap_err();
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn grant_status_reads_strictly() {
    let fake = Fake::new(
        json!({"grant_id": "g-1", "active": true, "expires_at": null, "revoked_at": null}),
    );
    let status = authorizer(fake.clone()).grant_status("g-1").await.unwrap();
    assert!(status.is_active_at(1_788_100_000));
    assert_eq!(
        fake.urls.lock().unwrap()[0],
        "https://nebartva.example/v1/grants/g-1"
    );
    let mismatched = authorizer(Fake::new(
        json!({"grant_id": "g-2", "active": true, "expires_at": null, "revoked_at": null}),
    ))
    .grant_status("g-1")
    .await;
    assert!(mismatched.is_err());
    let not_found = Arc::new(Fake {
        answer: json!({"error": "grant_not_found"}),
        status: 404,
        delay: None,
        sent: Mutex::new(Vec::new()),
        urls: Mutex::new(Vec::new()),
    });
    assert_eq!(
        authorizer(not_found)
            .grant_status("g-1")
            .await
            .unwrap_err()
            .category(),
        ErrorCategory::GrantNotFound
    );
}

fn callback(path: &str, method: Method, token: Option<&str>, body: Value) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

fn validation_body(requested: Value) -> Value {
    json!({"agent_id": "agent-a", "session_fingerprint": "fp", "type": "example.access",
           "payload": {"resource": "example"}, "requested": requested})
}

#[tokio::test]
async fn callback_router_serves_validation() {
    let config = Arc::new(config());
    let app: Router = callback_router(
        config,
        Arc::new(standing_access_policy("example", "Use the example service.").unwrap()),
        None,
    );
    let path = "/.well-known/nebartva/validate";
    let standing = validation_body(json!({"scope": "agent", "standing": true}));
    let (status, value) = read(
        app.clone()
            .oneshot(callback(
                path,
                Method::POST,
                Some(VALIDATION),
                standing.clone(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["valid"], true);
    assert_eq!(value["display"]["title"], "example access");
    let (status, _) = read(
        app.clone()
            .oneshot(callback(
                path,
                Method::GET,
                Some(VALIDATION),
                standing.clone(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let response = app
        .clone()
        .oneshot(callback(path, Method::GET, Some(VALIDATION), json!({})))
        .await
        .unwrap();
    assert_eq!(response.headers()["allow"], "POST");
    let (status, value) = read(
        app.clone()
            .oneshot(callback(path, Method::POST, None, standing))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(value, json!({"error": "callback_unauthorized"}));
    let finite = validation_body(json!({"scope": "session", "standing": false, "ttl_seconds": 60}));
    let (_, value) = read(
        app.clone()
            .oneshot(callback(path, Method::POST, Some(VALIDATION), finite))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        value,
        json!({"valid": false, "rejection_code": "scope_unsupported"})
    );
    let huge = json!({"x": "y".repeat(70_000)});
    let (status, _) = read(
        app.oneshot(callback(path, Method::POST, Some(VALIDATION), huge))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn policy_bugs_are_500() {
    let policy = |request: &ValidationRequest| {
        ValidationResult::Accept(nebartva_resource::Accept::new(
            "example.access",
            request.payload.clone(),
            "",
            "s",
        ))
    };
    let app: Router = callback_router(Arc::new(config()), Arc::new(policy), None);
    let (status, value) = read(
        app.oneshot(callback(
            "/.well-known/nebartva/validate",
            Method::POST,
            Some(VALIDATION),
            validation_body(json!({"scope": "agent", "standing": true})),
        ))
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(value, json!({"error": "validation_response_invalid"}));
}

#[tokio::test]
async fn async_policies_and_revocation_hooks() {
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = seen.clone();
    let hook = RevocationHook::new(move |notice| {
        let sink = sink.clone();
        async move {
            if notice.grant_id == "fail" {
                return Err(HookError);
            }
            sink.lock().unwrap().push(notice.grant_id);
            Ok(())
        }
    });
    let policy = async_policy(|_request: ValidationRequest| async move {
        ValidationResult::reject_with(RejectionCode::CapabilityInvalid)
    });
    let app: Router = callback_router(Arc::new(config()), Arc::new(policy), Some(hook));
    let path = "/.well-known/nebartva/revocations";
    let (status, _) = read(
        app.clone()
            .oneshot(callback(
                path,
                Method::POST,
                Some(VALIDATION),
                json!({"grant_id": "g-1"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(*seen.lock().unwrap(), vec!["g-1".to_owned()]);
    let (status, _) = read(
        app.clone()
            .oneshot(callback(
                path,
                Method::POST,
                Some(VALIDATION),
                json!({"grant_id": "fail"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (_, value) = read(
        app.oneshot(callback(
            "/.well-known/nebartva/validate",
            Method::POST,
            Some(VALIDATION),
            validation_body(json!({"scope": "agent", "standing": true})),
        ))
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(
        value,
        json!({"valid": false, "rejection_code": "capability_invalid"})
    );
}

fn request(capability_type: &str, payload: Value, requested: GrantOption) -> ValidationRequest {
    ValidationRequest {
        agent_id: "agent-a".into(),
        session_fingerprint: "fp".into(),
        capability_type: capability_type.into(),
        payload,
        requested,
    }
}

#[test]
fn grant_table_policy_applies_rules_and_presets() {
    let table = grant_table_policy([(
        "viewer.order",
        GrantPolicy::new(
            Canonicalizer::function(|payload| {
                payload
                    .get("order")
                    .and_then(Value::as_str)
                    .map(|order| json!({"order": order}))
                    .ok_or(RejectionCode::CapabilityInvalid)
            }),
            nebartva_resource::Text::function(|payload| format!("Order {}", payload["order"])),
            "Place one order.",
        )
        .scope(ScopeRule::Session)
        .max_ttl_seconds(3600)
        .approval_options(vec![
            ApprovalOption::new("15 minutes", GrantOption::finite(GrantScope::Session, 900)),
            ApprovalOption::new("1 hour", GrantOption::finite(GrantScope::Session, 3600)),
        ]),
    )])
    .unwrap();
    let session = |ttl| GrantOption::finite(GrantScope::Session, ttl);
    let result = table.decide(&request(
        "viewer.order",
        json!({"order": "o-1", "x": 1}),
        session(900),
    ));
    let ValidationResult::Accept(accept) = result else {
        panic!("expected accept, got {result:?}");
    };
    assert_eq!(accept.canonical_payload, json!({"order": "o-1"}));
    assert_eq!(accept.display.title, "Order \"o-1\"");
    let labels: Vec<_> = accept
        .approval_options
        .iter()
        .map(|o| o.label.as_str())
        .collect();
    assert_eq!(labels, ["1 hour"]);
    let answer = nebartva_resource::build_validation_answer(
        &session(900),
        &ValidationResult::Accept(accept),
    );
    assert!(answer.is_ok());
    assert_eq!(
        table.decide(&request(
            "viewer.order",
            json!({"order": "o"}),
            session(7200)
        )),
        ValidationResult::ttl_out_of_range(3600)
    );
    assert_eq!(
        table.decide(&request(
            "viewer.order",
            json!({"order": "o"}),
            GrantOption::finite(GrantScope::Agent, 60)
        )),
        ValidationResult::reject_with(RejectionCode::ScopeUnsupported)
    );
    assert_eq!(
        table.decide(&request("viewer.order", json!({}), session(60))),
        ValidationResult::reject_with(RejectionCode::CapabilityInvalid)
    );
    assert_eq!(
        table.decide(&request("viewer.other", json!({}), session(60))),
        ValidationResult::reject_with(RejectionCode::CapabilityInvalid)
    );
}

#[test]
fn secrets_are_redacted() {
    let config = config();
    let debug = format!("{config:?}");
    assert!(!debug.contains("synthetic-service-token"));
    assert!(!debug.contains(VALIDATION));
    assert!(debug.contains("[REDACTED]"));
}
