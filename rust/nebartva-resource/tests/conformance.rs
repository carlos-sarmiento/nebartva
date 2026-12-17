//! Runs the shared resource conformance vectors (`conformance/resource/`)
//! against this crate's real code paths.
//!
//! The authority is replaced by an in-process transport that records the
//! outgoing request and returns the vector's answer, and the clock is frozen
//! at the vector's `now`. This validates request construction and answer
//! handling only; it does not exercise a real authority.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
#[cfg(feature = "axum")]
use nebartva_resource::axum::VerifiedBody;
use nebartva_resource::{
    Accept, ApprovalOption, Authorizer, BodyDigest, BoxFuture, Canonical, Canonicalizer,
    Capability, DecisionPolicy, DigestVerifier, DiscoveryOptions, Display, GrantOption,
    GrantPolicy, GrantScope, JsonRpcCall, Principal, Reject, RejectionCode, RequestBody,
    RequestFacts, ResourceConfig, ResourceError, RevocationHook, RevocationNotice, ScopeRule,
    TRUST_ROOTS_PEM, TRUST_ROOTS_VERSION, Transport, TransportError, TransportRequest,
    TransportResponse, ValidationRequest, ValidationResult, Verified, VerifyOptions,
    build_validation_answer, check_callback, grant_table_policy, handle_revocation,
    handle_validation, is_discovery, parse_duration, render_json, render_jsonrpc, routing_path,
    standing_access_policy,
};
use serde_json::{Value, json};

const SUITE: &str = "nebartva.resource-conformance.v1";
const KNOWN_FEATURES: [&str; 22] = [
    "authority_transport",
    "trust_roots",
    "body_digest_override",
    "default_capability",
    "explicit_attestation",
    "other_credentials",
    "renderers",
    "ca_file",
    "capability_override",
    "coverage_detail",
    "decision_policy",
    "discovery_options",
    "grant_status",
    "grant_table_policy",
    "principal_on_denial",
    "request_channel",
    "revocation",
    "session_id",
    "strict_json",
    "token_charset",
    "token_files",
    "validation_response_builder",
];
/// This crate implements every optional feature. Without the `reqwest`
/// feature it has no HTTPS transport of its own, so only the cases that need
/// one (`authority_transport`) are skipped, and only in that build.
#[cfg(feature = "reqwest")]
const SUPPORTED: [&str; 22] = KNOWN_FEATURES;
#[cfg(not(feature = "reqwest"))]
const SUPPORTED: [&str; 21] = [
    "trust_roots",
    "body_digest_override",
    "default_capability",
    "explicit_attestation",
    "other_credentials",
    "renderers",
    "ca_file",
    "capability_override",
    "coverage_detail",
    "decision_policy",
    "discovery_options",
    "grant_status",
    "grant_table_policy",
    "principal_on_denial",
    "request_channel",
    "revocation",
    "session_id",
    "strict_json",
    "token_charset",
    "token_files",
    "validation_response_builder",
];

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/resource")
}

fn default_config() -> Value {
    json!({
        "authority_url": "https://nebartva.example",
        "service_id": "example",
        "service_token": "synthetic-service-token-000000000000000",
        "validation_token": "synthetic-validation-token-0000000000000",
        "timeout": "5s",
    })
}

fn merged(base: &Value, overrides: Option<&Value>) -> Value {
    let mut base = base.clone();
    if let (Some(base), Some(Value::Object(overrides))) = (base.as_object_mut(), overrides) {
        for (key, value) in overrides {
            base.insert(key.clone(), value.clone());
        }
    }
    base
}

fn config(overrides: Option<&Value>) -> ResourceConfig {
    ResourceConfig::from_value(merged(&default_config(), overrides)).expect("vector config")
}

#[derive(Default)]
struct Tally {
    run: usize,
    skipped: usize,
    failures: Vec<String>,
    by_file: BTreeMap<String, (usize, usize)>,
}

impl Tally {
    fn check(&mut self, file: &str, case: &str, ok: bool, detail: impl FnOnce() -> String) {
        if !ok {
            self.failures.push(format!("{file}:{case}: {}", detail()));
        }
    }
}

fn load(name: &str) -> Value {
    let text = std::fs::read_to_string(vectors_dir().join(name)).expect("vector file");
    let document: Value = serde_json::from_str(&text).expect("vector JSON");
    assert_eq!(document["suite"], SUITE, "{name}");
    document
}

/// The supported cases of one file with the file's defaults.
fn cases(tally: &mut Tally, name: &str) -> (Value, Vec<Value>) {
    let document = load(name);
    let mut selected = Vec::new();
    for case in document["cases"].as_array().unwrap() {
        let requires: Vec<&str> = case
            .get("requires")
            .and_then(Value::as_array)
            .map(|list| list.iter().map(|item| item.as_str().unwrap()).collect())
            .unwrap_or_default();
        for feature in &requires {
            assert!(
                KNOWN_FEATURES.contains(feature),
                "{name}:{} unknown feature {feature}",
                case["name"]
            );
        }
        let entry = tally.by_file.entry(name.to_owned()).or_default();
        if requires.iter().all(|feature| SUPPORTED.contains(feature)) {
            tally.run += 1;
            entry.0 += 1;
            selected.push(case.clone());
        } else {
            tally.skipped += 1;
            entry.1 += 1;
        }
    }
    (
        document.get("defaults").cloned().unwrap_or(json!({})),
        selected,
    )
}

fn body_bytes(value: Option<&Value>) -> Bytes {
    match value {
        None | Some(Value::Null) => Bytes::new(),
        Some(value) => {
            if let Some(text) = value.get("utf8").and_then(Value::as_str) {
                Bytes::from(text.as_bytes().to_vec())
            } else {
                let encoded = value["base64url"].as_str().unwrap();
                Bytes::from(URL_SAFE_NO_PAD.decode(encoded).unwrap())
            }
        }
    }
}

fn header_map(pairs: &Value) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for pair in pairs.as_array().into_iter().flatten() {
        let name = HeaderName::from_bytes(pair[0].as_str().unwrap().as_bytes()).unwrap();
        let value = HeaderValue::from_str(pair[1].as_str().unwrap()).unwrap();
        headers.append(name, value);
    }
    headers
}

/// Request facts for a vector request. A precomputed digest the package
/// refuses to construct is that refusal (`request_invalid`).
fn facts(request: &Value) -> Result<RequestFacts, nebartva_resource::ResourceError> {
    let method = Method::from_bytes(request["method"].as_str().unwrap().as_bytes()).unwrap();
    let target = request["target"].as_str().unwrap();
    let headers = header_map(&request["headers"]);
    let facts = match request.get("body_sha256").and_then(Value::as_str) {
        Some(digest) => {
            RequestFacts::with_digest(method, target, headers, BodyDigest::from_base64url(digest)?)
        }
        None => RequestFacts::new(method, target, headers, body_bytes(request.get("body"))),
    };
    let facts = match request.get("path").and_then(Value::as_str) {
        Some(path) => facts.with_path(path),
        None => facts,
    };
    Ok(match request.get("mount_prefix").and_then(Value::as_str) {
        Some(prefix) => facts.with_mount_prefix(prefix),
        None => facts,
    })
}

fn padded(response: &Value) -> Vec<u8> {
    let mut data = match response.get("body_text").and_then(Value::as_str) {
        Some(text) => text.as_bytes().to_vec(),
        None => serde_json::to_vec(&response["body"]).unwrap(),
    };
    if let Some(size) = response.get("pad_to_bytes").and_then(Value::as_u64) {
        let size = usize::try_from(size).unwrap();
        assert!(data.len() <= size);
        data.resize(size, b' ');
    }
    data
}

/// The fake authority: records requests and answers with a fixed response.
struct FakeAuthority {
    answer: Option<(u16, Vec<u8>)>,
    sent: Mutex<Vec<TransportRequest>>,
}

impl Transport for FakeAuthority {
    fn send(
        &self,
        request: TransportRequest,
    ) -> BoxFuture<'_, Result<TransportResponse, TransportError>> {
        self.sent.lock().unwrap().push(request.clone());
        let answer = self.answer.clone();
        Box::pin(async move {
            let (status, body) = answer.expect("the authority must not be called");
            let mut body = Bytes::from(body);
            body.truncate(request.max_response_bytes + 1);
            Ok(TransportResponse {
                status: StatusCode::from_u16(status).unwrap(),
                body,
            })
        })
    }
}

struct Outcome {
    verified: Result<Verified, (u16, String)>,
    /// The principal a denial error carried.
    error_principal: Option<Value>,
    /// The error itself, for its reason and body.
    error: Option<ResourceError>,
    sent: Vec<TransportRequest>,
}

impl Outcome {
    /// A usage error: `internal_error`, raised before any request.
    fn usage(&self) -> bool {
        matches!(&self.verified, Err((_, category)) if category == "internal_error")
            && self.sent.is_empty()
    }

    /// The error as a vector compares it; reason and body only when named.
    fn error_matches(&self, expected: &Value) -> bool {
        let Some(error) = &self.error else {
            return false;
        };
        let status = u64::from(error.status().as_u16());
        (expected["status"].as_u64() == Some(status))
            && expected["category"] == error.category().as_str()
            && self.error_principal.as_ref() == expected.get("principal")
            && expected
                .get("reason")
                .is_none_or(|reason| reason.as_str() == error.reason())
            && expected
                .get("body")
                .is_none_or(|body| *body == error.body())
    }
}

fn run_verify(
    config: ResourceConfig,
    request: &Value,
    answer: Option<&Value>,
    options: VerifyOptions,
    now: i64,
) -> Outcome {
    run_verify_with(config, request, answer, options, now, None, "verify")
}

fn run_verify_with(
    config: ResourceConfig,
    request: &Value,
    answer: Option<&Value>,
    options: VerifyOptions,
    now: i64,
    authorizer_options: Option<&Value>,
    call: &str,
) -> Outcome {
    let authority = Arc::new(FakeAuthority {
        answer: answer.map(|answer| {
            (
                u16::try_from(answer["status"].as_u64().unwrap()).unwrap(),
                padded(answer),
            )
        }),
        sent: Mutex::new(Vec::new()),
    });
    let mut authorizer =
        Authorizer::with_transport(config, authority.clone()).with_clock(move || Some(now));
    if let Some(default) = authorizer_options.and_then(|value| value.get("default_capability")) {
        match authorizer.with_default_capability(Capability::new(
            default["type"].as_str().unwrap(),
            default["payload"].clone(),
        )) {
            Ok(built) => authorizer = built,
            Err(error) => {
                return Outcome {
                    verified: Err((
                        error.status().as_u16(),
                        error.category().as_str().to_owned(),
                    )),
                    error_principal: None,
                    error: Some(error),
                    sent: Vec::new(),
                };
            }
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let mut error_principal = None;
    let mut kept = None;
    let verified = facts(request)
        .and_then(|facts| {
            runtime.block_on(async {
                match call {
                    "authorize" => authorizer
                        .authorize(&facts, &options)
                        .await
                        .map(Verified::Authorized),
                    "authenticate" => authorizer
                        .authenticate_with(&facts, &options)
                        .await
                        .map(Verified::Authenticated),
                    _ => authorizer.verify(&facts, &options).await,
                }
            })
        })
        .map_err(|error| {
            error_principal = error.principal().map(principal_json);
            let mapped = (
                error.status().as_u16(),
                error.category().as_str().to_owned(),
            );
            kept = Some(error);
            mapped
        });
    let sent = authority.sent.lock().unwrap().clone();
    Outcome {
        verified,
        error_principal,
        error: kept,
        sent,
    }
}

fn error_of(expect: &Value) -> Option<(u16, String)> {
    let error = expect.get("error")?;
    Some((
        u16::try_from(error["status"].as_u64().unwrap()).unwrap(),
        error["category"].as_str().unwrap().to_owned(),
    ))
}

fn options_of(input: &Value) -> VerifyOptions {
    let mut options = VerifyOptions::new();
    let Some(raw) = input.get("options") else {
        return options;
    };
    if let Some(capability) = raw.get("capability") {
        let mut value = Capability::new(
            capability["type"].as_str().unwrap(),
            capability["payload"].clone(),
        );
        if capability.get("allow_target_subset") == Some(&json!(true)) {
            value = value.with_target_subset();
        }
        if capability.get("allow_field_subset") == Some(&json!(true)) {
            value = value.with_field_subset();
        }
        options = options.capability(value);
    }
    if let Some(policy) = raw.get("policy") {
        let mut value = DecisionPolicy::none();
        if policy.get("require_session_scope") == Some(&json!(true)) {
            value = value.require_session_scope();
        }
        if let Some(seconds) = policy
            .get("max_remaining_ttl_seconds")
            .and_then(Value::as_i64)
        {
            value = value.max_remaining_ttl_seconds(seconds);
        }
        if policy.get("refuse_standing") == Some(&json!(true)) {
            value = value.refuse_standing();
        }
        options = options.policy(value);
    }
    if raw.get("include_request_channel") == Some(&json!(true)) {
        options = options.include_request_channel();
    }
    if raw.get("response_detail") == Some(&json!("coverage")) {
        options = options.coverage_detail();
    }
    if raw.get("include_session_id") == Some(&json!(true)) {
        options = options.include_session_id();
    }
    if raw.get("include_principal_on_denial") == Some(&json!(true)) {
        options = options.include_principal_on_denial();
    }
    if let Some(attestation) = raw.get("attestation").and_then(Value::as_str) {
        options = options.attestation(attestation);
    }
    if raw.get("reject_other_credentials") == Some(&json!(true)) {
        options = options.reject_other_credentials();
    }
    if let Some(discovery) = raw.get("discovery_options") {
        let mut value = DiscoveryOptions::default();
        if let Some(paths) = discovery.get("paths").and_then(Value::as_array) {
            value = value.paths(paths.iter().filter_map(Value::as_str));
        }
        if let Some(methods) = discovery.get("extra_methods").and_then(Value::as_array) {
            value = value.extra_methods(methods.iter().filter_map(Value::as_str));
        }
        if discovery.get("get_is_discovery") == Some(&json!(true)) {
            value = value.get_is_discovery(true);
        }
        options = options.discovery(value);
    }
    options
}

fn principal_json(principal: &Principal) -> Value {
    let mut value = json!({
        "agent_id": principal.agent_id,
        "runtime_id": principal.runtime_id,
        "session_fingerprint": principal.session_fingerprint,
    });
    if let Some(relay) = &principal.relay_id {
        value["relay_id"] = json!(relay);
    }
    if let Some(session) = &principal.session_id {
        value["session_id"] = json!(session);
    }
    value
}

/// Every verified field this crate exposes, in the vectors' shape.
fn verified_json(verified: &Verified) -> Value {
    match verified {
        Verified::Authorized(authorization) => {
            let mut value = json!({
                "agent_id": authorization.principal.agent_id,
                "principal": principal_json(&authorization.principal),
                "grant_id": authorization.grant_id,
                "scope": authorization.scope.as_str(),
                "expires_at": authorization.expires_at,
            });
            if let Some(channel) = &authorization.request_channel {
                value["request_channel"] = json!(channel);
            }
            if let Some(coverage) = &authorization.coverage {
                value["coverage"] = json!({
                    "covered_by": coverage.covered_by.as_str(),
                    "standing": coverage.standing,
                    "overridden": coverage.overridden,
                });
            }
            value
        }
        Verified::Authenticated(authentication) => json!({
            "agent_id": authentication.principal.agent_id,
            "principal": principal_json(&authentication.principal),
        }),
    }
}

fn allow_for(request: &Value) -> Value {
    let principal = json!({
        "agent_id": "agent-a",
        "runtime_id": "agent-runtime",
        "session_fingerprint": "synthetic-session-fingerprint",
    });
    let Ok(facts) = facts(request) else {
        return json!({"status": 500, "body": null});
    };
    let discovery = facts.body_bytes().is_some_and(|body| {
        is_discovery(
            facts.method(),
            &facts.routing_path(),
            body,
            &DiscoveryOptions::default(),
        )
    });
    let body = if discovery {
        json!({"version": "nebartva.request-authentication.v1", "authenticated": true,
               "agent_id": "agent-a", "expires_at": 1_788_100_030, "retry": false,
               "principal": principal})
    } else {
        json!({"version": "nebartva.request-authorization.v1", "allowed": true,
               "grant_id": "synthetic-grant", "scope": "agent", "expires_at": null,
               "retry": false, "principal": principal})
    };
    json!({"status": 200, "body": body})
}

fn sent_body(request: &TransportRequest) -> Value {
    serde_json::from_slice(request.body.as_ref().unwrap()).unwrap()
}

fn observed_request(tally: &mut Tally) {
    let file = "observed-request.json";
    let (_, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let expect = &case["expect"];
        let answer = error_of(expect).is_none().then(|| allow_for(input));
        let outcome = run_verify(
            config(None),
            input,
            answer.as_ref(),
            options_of(&case),
            1_788_100_000,
        );
        if let Some(error) = error_of(expect) {
            tally.check(
                file,
                name,
                outcome.verified.as_ref().err() == Some(&error),
                || format!("expected {error:?}, got {:?}", outcome.verified),
            );
            tally.check(file, name, outcome.sent.is_empty(), || {
                "the authority was called".into()
            });
            continue;
        }
        tally.check(
            file,
            name,
            outcome.verified.is_ok() && outcome.sent.len() == 1,
            || format!("unexpected outcome {:?}", outcome.verified),
        );
        if let Some(sent) = outcome.sent.first() {
            let body = sent_body(sent);
            tally.check(
                file,
                name,
                body["request_attestation"] == expect["attestation"]
                    && body["observed_request"] == expect["observed"],
                || format!("observed {}", body["observed_request"]),
            );
        }
    }
}

fn discovery(tally: &mut Tally) {
    let file = "discovery.json";
    let (_, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let mut options = DiscoveryOptions::default();
        if let Some(raw) = input.get("options") {
            if let Some(paths) = raw.get("paths").and_then(Value::as_array) {
                options = options.paths(paths.iter().map(|path| path.as_str().unwrap()));
            }
            if let Some(methods) = raw.get("extra_methods").and_then(Value::as_array) {
                options =
                    options.extra_methods(methods.iter().map(|method| method.as_str().unwrap()));
            }
        }
        let method = Method::from_bytes(input["method"].as_str().unwrap().as_bytes()).unwrap();
        let path = routing_path(
            input["path"].as_str().unwrap(),
            input.get("mount_prefix").and_then(Value::as_str),
        );
        let got = is_discovery(&method, &path, &body_bytes(input.get("body")), &options);
        let want = case["expect"]["discovery"].as_bool().unwrap();
        tally.check(file, name, got == want, || format!("discovery {got}"));
    }
}

fn authority_request(tally: &mut Tally) {
    let file = "authority-request.json";
    let (defaults, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let expect = &case["expect"];
        let config = ResourceConfig::from_value(merged(&defaults["config"], input.get("config")))
            .expect("config");
        let outcome = run_verify_with(
            config,
            &input["request"],
            Some(&input["authority_response"]),
            options_of(input),
            defaults["now"].as_i64().unwrap(),
            input.get("authorizer"),
            "verify",
        );
        if expect.get("usage_error") == Some(&json!(true)) {
            tally.check(file, name, outcome.usage(), || {
                format!("expected a usage error, got {:?}", outcome.verified)
            });
            continue;
        }
        let agent = outcome
            .verified
            .as_ref()
            .map(|verified| verified.agent_id().to_owned());
        tally.check(
            file,
            name,
            agent.as_deref().ok() == expect["result"]["agent_id"].as_str(),
            || format!("result {:?}", outcome.verified),
        );
        let wanted = &expect["authority_request"];
        let Some(sent) = outcome.sent.first() else {
            tally.check(file, name, false, || "no authority request".into());
            continue;
        };
        // The transport contract: the bearer becomes the Authorization header
        // and a body is sent as application/json.
        let headers = json!({
            "authorization": format!("Bearer {}", sent.bearer.expose()),
            "content-type": if sent.body.is_some() { "application/json" } else { "" },
        });
        tally.check(
            file,
            name,
            sent.method.as_str() == wanted["method"]
                && sent.url == wanted["url"].as_str().unwrap()
                && wanted["headers"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .all(|(key, value)| headers[key] == *value)
                && sent_body(sent) == wanted["body"],
            || format!("sent {} {} {}", sent.method, sent.url, sent_body(sent)),
        );
    }
}

fn decisions(tally: &mut Tally, file: &str, endpoint: &str) {
    let (defaults, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let expect = &case["expect"];
        let request = input.get("request").unwrap_or(&defaults["request"]);
        let outcome = run_verify_with(
            config(None),
            request,
            Some(&input["authority_response"]),
            options_of(input),
            defaults["now"].as_i64().unwrap(),
            None,
            input
                .get("call")
                .and_then(Value::as_str)
                .unwrap_or("verify"),
        );
        if expect.get("usage_error") == Some(&json!(true)) {
            tally.check(file, name, outcome.usage(), || {
                format!("expected a usage error, got {:?}", outcome.verified)
            });
            continue;
        }
        tally.check(
            file,
            name,
            outcome.sent.len() == 1 && outcome.sent[0].url.ends_with(endpoint),
            || "wrong endpoint".into(),
        );
        if let Some(error) = error_of(expect) {
            tally.check(
                file,
                name,
                outcome.verified.as_ref().err() == Some(&error)
                    && outcome.error_matches(&expect["error"]),
                || {
                    format!(
                        "expected {error:?}, got {:?} with principal {:?}",
                        outcome.verified, outcome.error_principal
                    )
                },
            );
            continue;
        }
        let wanted = expect
            .get("allow")
            .or_else(|| expect.get("authenticated"))
            .unwrap();
        match &outcome.verified {
            Ok(verified) => {
                let got = verified_json(verified);
                tally.check(file, name, got == *wanted, || format!("got {got}"));
            }
            Err(error) => tally.check(file, name, false, || format!("got error {error:?}")),
        }
    }
}

fn principal(tally: &mut Tally) {
    let file = "principal.json";
    let (_, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let value = case["input"]
            .get("principal")
            .cloned()
            .unwrap_or(Value::Null);
        let got = if case["input"].get("include_session_id") == Some(&json!(true)) {
            Principal::from_value_with_session_id(&value)
        } else {
            Principal::from_value(&value)
        };
        match case["expect"].get("principal") {
            Some(wanted) => tally.check(
                file,
                name,
                got.as_ref().map(principal_json).ok().as_ref() == Some(wanted),
                || format!("got {got:?}"),
            ),
            None => tally.check(
                file,
                name,
                got.as_ref().err().map(|error| error.category())
                    == case["expect"]["error"]["category"].as_str(),
                || format!("got {got:?}"),
            ),
        }
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn callback_auth(tally: &mut Tally) {
    let file = "callback-auth.json";
    let (defaults, cases) = cases(tally, file);
    let config = config(Some(&defaults["config"]));
    let policy = standing_access_policy("example", "summary").unwrap();
    let valid = serde_json::to_vec(&json!({
        "agent_id": "agent-a",
        "session_fingerprint": "synthetic-session-fingerprint",
        "type": "example.access",
        "payload": {"resource": "example"},
        "requested": {"scope": "agent", "standing": true},
    }))
    .unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let headers = header_map(&case["input"]["headers"]);
        let checked = check_callback(&config, &headers).map_err(|error| {
            (
                error.status().as_u16(),
                error.category().as_str().to_owned(),
            )
        });
        let response = block_on(handle_validation(
            &config,
            &policy,
            &Method::POST,
            &headers,
            &valid,
        ));
        match error_of(&case["expect"]) {
            Some(error) => tally.check(
                file,
                name,
                checked.as_ref().err() == Some(&error)
                    && response.status.as_u16() == error.0
                    && response.body.as_ref().unwrap()["error"] == error.1.as_str(),
                || format!("got {checked:?} / {response:?}"),
            ),
            None => tally.check(
                file,
                name,
                checked.is_ok() && response.body.as_ref().unwrap()["valid"] == true,
                || format!("got {checked:?} / {response:?}"),
            ),
        }
    }
}

fn method_of(input: &Value) -> Method {
    input
        .get("method")
        .and_then(Value::as_str)
        .map_or(Method::POST, |method| {
            Method::from_bytes(method.as_bytes()).unwrap()
        })
}

fn validate(tally: &mut Tally) {
    let file = "validate.json";
    let (defaults, cases) = cases(tally, file);
    let config = config(Some(&defaults["config"]));
    let standing =
        standing_access_policy("example", defaults["summary"].as_str().unwrap()).unwrap();
    let failing = |_: &nebartva_resource::ValidationRequest| ValidationResult::Unavailable;
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let policy: &dyn nebartva_resource::ValidationPolicy =
            if input.get("policy") == Some(&json!("fail")) {
                &failing
            } else {
                &standing
            };
        let response = block_on(handle_validation(
            &config,
            policy,
            &method_of(input),
            &header_map(&input["headers"]),
            &padded(input),
        ));
        tally.check(
            file,
            name,
            response
                .headers
                .get("cache-control")
                .and_then(|value| value.to_str().ok())
                == Some("no-store"),
            || "missing Cache-Control: no-store".into(),
        );
        match error_of(&case["expect"]) {
            Some(error) => tally.check(
                file,
                name,
                response.status.as_u16() == error.0
                    && response.body.as_ref().map(|body| &body["error"]) == Some(&json!(error.1))
                    && (error.0 != 405
                        || response.headers.get("allow").is_some_and(|v| v == "POST")),
                || format!("got {response:?}"),
            ),
            None => tally.check(
                file,
                name,
                response.status == StatusCode::OK
                    && response.body.as_ref() == Some(&case["expect"]["response"]),
                || format!("got {response:?}"),
            ),
        }
    }
}

/// Converts the language-neutral policy result. Results the Rust types
/// cannot represent (an unknown rejection code) are refusals by
/// construction and return `None`.
fn neutral_result(value: &Value) -> Option<ValidationResult> {
    if let Some(accept) = value.get("accept") {
        let options = accept
            .get("approval_options")
            .and_then(Value::as_array)
            .map(|options| {
                options
                    .iter()
                    .map(|option| {
                        let mut bare = option.clone();
                        let label = bare
                            .as_object_mut()
                            .unwrap()
                            .remove("label")
                            .and_then(|label| label.as_str().map(str::to_owned))
                            .unwrap_or_default();
                        ApprovalOption::new(label, GrantOption::from_value(&bare).unwrap())
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut result = Accept {
            canonical_type: accept["canonical_type"].as_str()?.to_owned(),
            canonical_payload: accept["canonical_payload"].clone(),
            display: Display {
                title: accept["display"]["title"].as_str()?.to_owned(),
                summary: accept["display"]["summary"].as_str()?.to_owned(),
            },
            approval_options: options,
            additional_data: None,
        };
        if let Some(data) = accept.get("additional_data") {
            result = result.additional_data(data.clone());
        }
        return Some(ValidationResult::Accept(result));
    }
    let reject = value.get("reject")?;
    let code = match reject.get("code") {
        None => None,
        Some(code) => Some(RejectionCode::parse(code.as_str()?)?),
    };
    Some(ValidationResult::Reject(Reject {
        code,
        max_ttl_seconds: reject.get("max_ttl_seconds").and_then(Value::as_i64),
    }))
}

fn validation_response(tally: &mut Tally) {
    let file = "validation-response.json";
    let (_, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let requested = GrantOption::from_value(&case["input"]["requested"]).unwrap();
        let got = neutral_result(&case["input"]["result"])
            .ok_or(())
            .and_then(|result| build_validation_answer(&requested, &result).map_err(|_| ()));
        match case["expect"].get("response") {
            Some(wanted) => tally.check(file, name, got.as_ref().ok() == Some(wanted), || {
                format!("got {got:?}")
            }),
            None => tally.check(file, name, got.is_err(), || format!("got {got:?}")),
        }
    }
}

fn grant_row(entry: &Value) -> Option<GrantPolicy> {
    let canonicalize = match entry.get("canonicalize") {
        None => Canonicalizer::Exact(entry["payload"].clone()),
        Some(marker) if marker == "none" => Canonicalizer::with_request(|_, _| Canonical::None),
        Some(marker) if marker == "agent" => Canonicalizer::with_request(|_, request| {
            Canonical::Payload(json!({ "agent": request.agent_id }))
        }),
        Some(marker) if marker == "fail" => {
            Canonicalizer::with_request(|_, _| Canonical::Unavailable)
        }
        Some(marker) => {
            let reject = Reject {
                code: RejectionCode::parse(marker["reject"].as_str().unwrap()),
                max_ttl_seconds: marker["max_ttl_seconds"].as_i64(),
            };
            Canonicalizer::with_request(move |_, _| Canonical::Reject(reject))
        }
    };
    let mut rules = GrantPolicy::new(
        canonicalize,
        entry["title"].as_str().unwrap().to_owned(),
        entry["summary"].as_str().unwrap().to_owned(),
    );
    if let Some(scopes) = entry.get("scopes") {
        let scopes: Vec<&str> = scopes
            .as_array()
            .unwrap()
            .iter()
            .map(|scope| scope.as_str().unwrap())
            .collect();
        rules = rules.scope(match scopes.as_slice() {
            ["session"] => ScopeRule::Session,
            ["agent"] => ScopeRule::Agent,
            ["session", "agent"] | ["agent", "session"] => ScopeRule::Any,
            // An empty scope set is not expressible with ScopeRule; the
            // vector must expect it to be refused.
            _ => return None,
        });
    }
    if entry.get("standing") == Some(&json!(true)) {
        rules = rules.standing(true);
    }
    if let Some(maximum) = entry.get("max_ttl_seconds").and_then(Value::as_i64) {
        rules = rules.max_ttl_seconds(maximum);
    }
    if let Some(minimum) = entry.get("min_ttl_seconds").and_then(Value::as_i64) {
        rules = rules.min_ttl_seconds(minimum);
    }
    if let Some(canonical_type) = entry.get("canonical_type").and_then(Value::as_str) {
        rules = rules.canonical_type(canonical_type);
    }
    if let Some(data) = entry.get("additional_data") {
        rules = rules.additional_data(data.clone());
    }
    if let Some(options) = entry.get("approval_options").and_then(Value::as_array) {
        rules = rules.approval_options(
            options
                .iter()
                .map(|option| {
                    let mut bare = option.clone();
                    let label = bare
                        .as_object_mut()
                        .unwrap()
                        .remove("label")
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .to_owned();
                    ApprovalOption::new(label, GrantOption::from_value(&bare).unwrap())
                })
                .collect(),
        );
    }
    Some(rules)
}

fn grant_table(tally: &mut Tally) {
    let file = "grant-table.json";
    let (defaults, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let expect = &case["expect"];
        let construction_error = expect.get("construction_error") == Some(&json!(true));
        let policy: Result<Box<dyn nebartva_resource::ValidationPolicy>, ()> = if let Some(spec) =
            input.get("standing_access")
        {
            standing_access_policy(
                spec["service_id"].as_str().unwrap(),
                spec["summary"].as_str().unwrap(),
            )
            .map(|policy| match spec.get("title").and_then(Value::as_str) {
                Some(title) => policy.title(title),
                None => policy,
            })
            .map(|policy| Box::new(policy) as Box<dyn nebartva_resource::ValidationPolicy>)
            .map_err(|_| ())
        } else {
            let table = input.get("table").unwrap_or(&defaults["table"]);
            let rows: Option<Vec<(String, GrantPolicy)>> = table
                .as_object()
                .unwrap()
                .iter()
                .map(|(type_, entry)| grant_row(entry).map(|row| (type_.clone(), row)))
                .collect();
            match rows {
                Some(rows) => grant_table_policy(rows)
                    .map(|policy| Box::new(policy) as Box<dyn nebartva_resource::ValidationPolicy>)
                    .map_err(|_| ()),
                None => Err(()),
            }
        };
        let Ok(policy) = policy else {
            tally.check(file, name, construction_error, || {
                "the table was refused".into()
            });
            continue;
        };
        if construction_error {
            tally.check(file, name, false, || "the table was accepted".into());
            continue;
        }
        let request = &input["request"];
        let requested = GrantOption::from_value(&request["requested"]).unwrap();
        let validation = ValidationRequest {
            agent_id: "agent-a".into(),
            session_fingerprint: "f".into(),
            capability_type: request["type"].as_str().unwrap().to_owned(),
            payload: request["payload"].clone(),
            requested,
        };
        let result = block_on(policy.validate(&validation));
        if expect.get("policy_failure") == Some(&json!(true)) {
            tally.check(file, name, result == ValidationResult::Unavailable, || {
                format!("got {result:?}")
            });
            continue;
        }
        let got = build_validation_answer(&requested, &result);
        tally.check(
            file,
            name,
            got.as_ref().ok() == expect.get("response"),
            || format!("got {got:?}"),
        );
    }
}

fn render(tally: &mut Tally) {
    let file = "render.json";
    let (defaults, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let expect = &case["expect"];
        let request = input.get("request").unwrap_or(&defaults["request"]);
        let outcome = run_verify(
            config(None),
            request,
            input.get("authority_response"),
            options_of(input),
            defaults["now"].as_i64().unwrap(),
        );
        let Some(error) = outcome.error else {
            tally.check(file, name, false, || "the request was not refused".into());
            continue;
        };
        let call = facts(request).ok().and_then(|facts| match facts.body() {
            RequestBody::Bytes(body) => JsonRpcCall::parse(body),
            RequestBody::Digest(_) => None,
        });
        let spec = &input["renderer"];
        let rendered = if spec["kind"] == "json" {
            render_json(&error)
        } else {
            render_jsonrpc(
                &error,
                call.as_ref(),
                spec.get("code").and_then(Value::as_i64).unwrap_or(-32001),
                spec.get("http_status")
                    .and_then(Value::as_u64)
                    .map(|status| StatusCode::from_u16(u16::try_from(status).unwrap()).unwrap()),
            )
        };
        let headers_ok = expect["headers"]
            .as_object()
            .unwrap()
            .iter()
            .all(|(name, value)| {
                rendered
                    .headers
                    .get(name.as_str())
                    .and_then(|got| got.to_str().ok())
                    == value.as_str()
            });
        tally.check(
            file,
            name,
            u64::from(rendered.status.as_u16()) == expect["status"].as_u64().unwrap()
                && headers_ok
                && rendered.body == expect["body"],
            || format!("got {rendered:?}"),
        );
    }
}

fn revocation(tally: &mut Tally) {
    let file = "revocation.json";
    let (defaults, cases) = cases(tally, file);
    let config = config(Some(&defaults["config"]));
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let received: Arc<Mutex<Vec<RevocationNotice>>> = Arc::default();
        let sink = received.clone();
        let fail = input.get("hook") == Some(&json!("fail"));
        let hook = RevocationHook::new(move |notice| {
            let sink = sink.clone();
            async move {
                if fail {
                    return Err(nebartva_resource::HookError);
                }
                sink.lock().unwrap().push(notice);
                Ok(())
            }
        });
        let body = padded(input);
        let (response, _) = block_on(handle_revocation(
            &config,
            Some(&hook),
            &method_of(input),
            &header_map(&input["headers"]),
            &body,
        ));
        tally.check(
            file,
            name,
            response
                .headers
                .get("cache-control")
                .and_then(|value| value.to_str().ok())
                == Some("no-store"),
            || "missing Cache-Control: no-store".into(),
        );
        let expect = &case["expect"];
        if let Some(error) = error_of(expect) {
            tally.check(
                file,
                name,
                response.status.as_u16() == error.0
                    && response.body.as_ref().unwrap()["error"] == error.1.as_str()
                    && received.lock().unwrap().is_empty(),
                || format!("got {response:?}"),
            );
            continue;
        }
        let notices = received.lock().unwrap();
        let got = notices.first().map(|notice| {
            json!({
                "grant_id": notice.grant_id,
                "revoked_at": notice.revoked_at.map(|at| json!({"unix": at})),
                "reason": notice.reason,
            })
        });
        tally.check(
            file,
            name,
            response.status.as_u16() == expect["status"].as_u64().unwrap() as u16
                && got.as_ref() == Some(&expect["notice"]),
            || format!("got {response:?} {got:?}"),
        );
    }
}

fn grant_status(tally: &mut Tally) {
    let file = "grant-status.json";
    let (defaults, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let answer = &input["authority_response"];
        let authority = Arc::new(FakeAuthority {
            answer: Some((
                u16::try_from(answer["status"].as_u64().unwrap()).unwrap(),
                padded(answer),
            )),
            sent: Mutex::new(Vec::new()),
        });
        let config = ResourceConfig::from_value(defaults["config"].clone()).unwrap();
        let now = defaults["now"].as_i64().unwrap();
        let authorizer =
            Authorizer::with_transport(config, authority.clone()).with_clock(move || Some(now));
        let got = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(authorizer.grant_status(input["grant_id"].as_str().unwrap()));
        let sent = authority.sent.lock().unwrap().clone();
        let expect = &case["expect"];
        if let Some(error) = error_of(expect) {
            let got = got.map_err(|error| {
                (
                    error.status().as_u16(),
                    error.category().as_str().to_owned(),
                )
            });
            tally.check(file, name, got.as_ref().err() == Some(&error), || {
                format!("expected {error:?}, got {got:?}")
            });
            continue;
        }
        let wanted = &expect["authority_request"];
        tally.check(
            file,
            name,
            sent.len() == 1
                && sent[0].method.as_str() == wanted["method"]
                && sent[0].url == wanted["url"].as_str().unwrap()
                && sent[0].body.is_none()
                && wanted["headers"]["authorization"]
                    == json!(format!("Bearer {}", sent[0].bearer.expose())),
            || format!("sent {:?}", sent.first().map(|request| &request.url)),
        );
        let got = got.as_ref().ok().map(|status| {
            json!({
                "grant_id": status.grant_id,
                "active": status.active,
                "expires_at": status.expires_at,
                "revoked_at": status.revoked_at,
            })
        });
        tally.check(file, name, got.as_ref() == Some(&expect["status"]), || {
            format!("got {got:?}")
        });
    }
}

fn config_vectors(tally: &mut Tally) {
    let file = "config.json";
    let (_, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        // Token files live under a scratch root; absolute vector paths are
        // re-rooted there and relative paths stay relative.
        let root = tempfile::tempdir().unwrap();
        let reroot = |path: &str| -> String {
            if Path::new(path).is_absolute() {
                root.path()
                    .join(path.trim_start_matches('/'))
                    .to_string_lossy()
                    .into_owned()
            } else {
                path.to_owned()
            }
        };
        for (path, content) in case["input"]
            .get("files")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if Path::new(path).is_absolute() {
                let target = PathBuf::from(reroot(path));
                std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                std::fs::write(target, content.as_str().unwrap()).unwrap();
            }
        }
        let mut block = case["input"]["nebartva"].clone();
        for key in ["service_token_file", "validation_token_file", "ca_file"] {
            if let Some(path) = block.get(key).and_then(Value::as_str) {
                block[key] = json!(reroot(path));
            }
        }
        let got = ResourceConfig::from_value(block);
        #[cfg(feature = "reqwest")]
        if let Ok(config) = &got
            && config.ca_pem().is_some()
        {
            // The bundle loads into the authority transport.
            tally.check(file, name, Authorizer::new(config.clone()).is_ok(), || {
                "the ca_file bundle did not load into the transport".into()
            });
        }
        match case["expect"].get("config") {
            Some(wanted) => {
                let got_json = got.as_ref().ok().map(|config| {
                    let mut value = json!({
                        "authority_url": config.authority_url(),
                        "service_id": config.service_id(),
                        "service_token": config.service_token().expose(),
                        "validation_token": config.validation_token().expose(),
                        "timeout_ms": config.timeout().as_millis() as u64,
                    });
                    if config.ca_file().is_some() {
                        value["ca_file"] = case["input"]["nebartva"]["ca_file"].clone();
                    }
                    value
                });
                tally.check(file, name, got_json.as_ref() == Some(wanted), || {
                    format!("got {got:?}")
                });
            }
            None => tally.check(
                file,
                name,
                got.as_ref().err().map(|error| error.category())
                    == case["expect"]["error"]["category"].as_str(),
                || format!("got {got:?}"),
            ),
        }
    }
}

fn duration(tally: &mut Tally) {
    let file = "duration.json";
    let (_, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = match case["input"]["value"].as_str() {
            Some(text) => parse_duration(text).map_err(|error| error.category()),
            None => Err("duration_invalid"),
        };
        match case["expect"].get("milliseconds") {
            Some(wanted) => tally.check(
                file,
                name,
                got.map(|duration| duration.as_millis() as u64).ok() == wanted.as_u64(),
                || format!("got {got:?}"),
            ),
            None => tally.check(
                file,
                name,
                got.as_ref().err().copied() == case["expect"]["error"]["category"].as_str(),
                || format!("got {got:?}"),
            ),
        }
    }
}

type Streamed = Result<Vec<u8>, (u16, String)>;

/// The `VerifiedBody` outcome (axum feature); `None` without the adapter.
#[cfg(feature = "axum")]
fn streamed_outcome(chunks: &[Bytes], expected: &BodyDigest) -> Option<Streamed> {
    Some(block_on(async {
        use http_body_util::BodyExt;
        let frames = chunks
            .iter()
            .cloned()
            .map(|chunk| Ok::<_, std::convert::Infallible>(http_body::Frame::data(chunk)));
        let inner = http_body_util::StreamBody::new(futures_lite_iter(frames));
        let mut body = VerifiedBody::new(inner, expected.clone());
        let mut received = Vec::new();
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(frame) => received.extend_from_slice(frame.data_ref().unwrap()),
                Err(error) => {
                    let error = error
                        .downcast::<nebartva_resource::ResourceError>()
                        .unwrap();
                    return Err((
                        error.status().as_u16(),
                        error.category().as_str().to_owned(),
                    ));
                }
            }
        }
        Ok(received)
    }))
}

#[cfg(not(feature = "axum"))]
fn streamed_outcome(_chunks: &[Bytes], _expected: &BodyDigest) -> Option<Streamed> {
    None
}

/// Streams the chunks through both verifiers this crate offers: the
/// framework-neutral `DigestVerifier` and the axum `VerifiedBody`.
fn body_digest(tally: &mut Tally) {
    let file = "body-digest.json";
    let (_, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let expected = BodyDigest::from_base64url(input["body_sha256"].as_str().unwrap()).unwrap();
        let chunks: Vec<Bytes> = input["chunks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|chunk| body_bytes(Some(chunk)))
            .collect();
        let mut verifier = DigestVerifier::new(expected.clone());
        let mut received = Vec::new();
        for chunk in &chunks {
            verifier.update(chunk);
            received.extend_from_slice(chunk);
        }
        let neutral = verifier.finish().map(|()| received).map_err(|error| {
            (
                error.status().as_u16(),
                error.category().as_str().to_owned(),
            )
        });
        let streamed = streamed_outcome(&chunks, &expected);
        let expect = &case["expect"];
        let wanted = match error_of(expect) {
            Some(error) => Err(error),
            None => Ok(body_bytes(expect.get("body")).to_vec()),
        };
        tally.check(
            file,
            name,
            neutral == wanted && streamed.as_ref().is_none_or(|streamed| *streamed == wanted),
            || format!("neutral {neutral:?}, streamed {streamed:?}"),
        );
    }
}

/// A ready stream over an iterator, without a futures dependency.
#[cfg(feature = "axum")]
fn futures_lite_iter<I: Iterator + Unpin>(iter: I) -> IterStream<I> {
    IterStream(iter)
}

#[cfg(feature = "axum")]
struct IterStream<I>(I);

#[cfg(feature = "axum")]
impl<I: Iterator + Unpin> futures_core::Stream for IterStream<I> {
    type Item = I::Item;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<I::Item>> {
        std::task::Poll::Ready(self.0.next())
    }
}

/// The DER bytes of every CERTIFICATE block in a PEM bundle.
fn pem_ders(pem: &str) -> Vec<Vec<u8>> {
    let mut ders = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let body = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let end = body.find("-----END CERTIFICATE-----").expect("PEM end");
        let text: String = body[..end].split_whitespace().collect();
        ders.push(
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .expect("PEM base64"),
        );
        rest = &body[end..];
    }
    ders
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn trust_store(tally: &mut Tally) {
    let file = "trust-store.json";
    let (defaults, cases) = cases(tally, file);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let (input, expect) = (&case["input"], &case["expect"]);
        if let Some(roots) = expect.get("roots") {
            let ok = TRUST_ROOTS_VERSION == roots["version"]
                && sha256_hex(TRUST_ROOTS_PEM.as_bytes()) == roots["sha256"]
                && pem_ders(TRUST_ROOTS_PEM).len() as u64
                    == roots["certificates"].as_u64().unwrap();
            tally.check(file, name, ok, || "the pinned bundle differs".into());
            continue;
        }
        if let Some(fingerprint) = input.get("fingerprint_sha256") {
            let found = pem_ders(TRUST_ROOTS_PEM)
                .iter()
                .any(|der| sha256_hex(der) == fingerprint.as_str().unwrap());
            tally.check(
                file,
                name,
                Some(found) == expect["trusted"].as_bool(),
                || format!("trusted = {found}"),
            );
            continue;
        }
        #[cfg(feature = "reqwest")]
        {
            let got = tls::connect(&defaults, &input["connect"]);
            let ok = match (error_of(expect), &got) {
                (Some(error), Err(got)) => *got == error,
                (None, Ok(status)) => *status == expect["status"],
                _ => false,
            };
            tally.check(file, name, ok, || format!("got {got:?}"));
        }
        #[cfg(not(feature = "reqwest"))]
        let _ = (&defaults, name);
    }
}

/// A local TLS fake authority issued by the vector's synthetic CA, reached
/// through the crate's own reqwest transport.
#[cfg(feature = "reqwest")]
mod tls {
    use std::sync::Arc;

    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

    pub(super) fn connect(defaults: &Value, connect: &Value) -> Result<Value, (u16, String)> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let certificate = CertificateDer::from_pem_slice(
                defaults["server_certificate"].as_str().unwrap().as_bytes(),
            )
            .unwrap();
            let key =
                PrivateKeyDer::from_pem_slice(defaults["server_key"].as_str().unwrap().as_bytes())
                    .unwrap();
            let server = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let answer = &defaults["authority_response"];
            let body = answer["body"].to_string();
            let response = format!(
                "HTTP/1.1 {} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                answer["status"], body.len()
            );
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let response = response.clone();
                    tokio::spawn(async move {
                        let Ok(mut stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let mut request = Vec::new();
                        let mut buffer = [0_u8; 1024];
                        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                            match stream.read(&mut buffer).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => request.extend_from_slice(&buffer[..read]),
                            }
                        }
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });
            let directory = tempfile::tempdir().unwrap();
            let ca_path = directory.path().join("ca.pem");
            std::fs::write(&ca_path, defaults["test_ca"].as_str().unwrap()).unwrap();
            if connect["ssl_cert_file"] == true {
                // SAFETY: the conformance runner is this binary's only test.
                unsafe { std::env::set_var("SSL_CERT_FILE", &ca_path) };
            }
            let mut block = defaults["config"].clone();
            block["authority_url"] = json!(format!("https://127.0.0.1:{port}"));
            if connect["ca_file"] == true {
                block["ca_file"] = json!(ca_path.to_str().unwrap());
            }
            let config = nebartva_resource::ResourceConfig::from_value(block).unwrap();
            let authorizer = nebartva_resource::Authorizer::new(config).unwrap();
            let got = authorizer
                .grant_status(defaults["grant_id"].as_str().unwrap())
                .await;
            // SAFETY: as above.
            unsafe { std::env::remove_var("SSL_CERT_FILE") };
            got.map(|status| {
                json!({
                    "grant_id": status.grant_id,
                    "active": status.active,
                    "expires_at": status.expires_at,
                    "revoked_at": status.revoked_at,
                })
            })
            .map_err(|error| (error.status().as_u16(), error.category().as_str().to_owned()))
        })
    }
}

type Runner = fn(&mut Tally);

#[test]
fn conformance_vectors() {
    let mut tally = Tally::default();
    let runners: [(&str, Runner); 17] = [
        ("trust-store", trust_store),
        ("observed-request", observed_request),
        ("discovery", discovery),
        ("authority-request", authority_request),
        ("authorization-decision", |tally| {
            decisions(
                tally,
                "authorization-decision.json",
                "/v1/request-authorize",
            )
        }),
        ("authentication-decision", |tally| {
            decisions(
                tally,
                "authentication-decision.json",
                "/v1/request-authenticate",
            )
        }),
        ("principal", principal),
        ("callback-auth", callback_auth),
        ("validate", validate),
        ("validation-response", validation_response),
        ("grant-table", grant_table),
        ("render", render),
        ("revocation", revocation),
        ("grant-status", grant_status),
        ("config", config_vectors),
        ("duration", duration),
        ("body-digest", body_digest),
    ];
    let kinds: BTreeSet<String> = std::fs::read_dir(vectors_dir())
        .unwrap()
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            (path.extension()? == "json").then(|| {
                let document: Value =
                    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
                document["kind"].as_str().unwrap().to_owned()
            })
        })
        .collect();
    let covered: BTreeSet<String> = runners.iter().map(|(kind, _)| (*kind).to_owned()).collect();
    assert_eq!(kinds, covered, "every vector kind needs a runner");
    for (_, runner) in runners {
        runner(&mut tally);
    }
    for (file, (run, skipped)) in &tally.by_file {
        eprintln!("  {file}: {run} run, {skipped} skipped");
    }
    eprintln!(
        "resource conformance: {} vectors run, {} skipped, {} failed",
        tally.run,
        tally.skipped,
        tally.failures.len()
    );
    assert!(
        tally.failures.is_empty(),
        "conformance failures:\n{}",
        tally.failures.join("\n")
    );
    #[cfg(feature = "reqwest")]
    assert_eq!(tally.skipped, 0, "this crate implements every feature");
    #[cfg(not(feature = "reqwest"))]
    assert_eq!(
        tally.skipped, 3,
        "only the cases needing the HTTPS transport are skipped"
    );
    let _ = GrantScope::Agent;
}
