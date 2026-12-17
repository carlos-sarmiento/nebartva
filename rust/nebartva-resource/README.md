# nebartva-resource

`nebartva-resource` is the Rust package for Nebartva resource services. It
authorizes each agent request online against the authority and answers the
authority's grant callbacks. It passes every
shared conformance vector in
[`conformance/resource/`](../../conformance/resource/README.md).

It is separate from `nebartva-client`, which signs requests for agents.

## Install

The package is not yet published to a public registry. Build it from this
repository (see Development) and pin the exact version you built. With Cargo, depend on it by path, or by Git
revision pinned to a full commit hash:

```toml
[dependencies]
nebartva-resource = { git = "https://github.com/carlos-sarmiento/nebartva", rev = "<commit>" }
```

The four resource packages (Python, npm, Rust, Go) behave identically and
share one version. It is a release counter, not semver, so pin the exact
version. `0.1.0` is yanked: it shipped the unverified digest reader.

## Configuration

`ResourceConfig` is the `nebartva` block. Embed it in the service's
serde model, or load it with `ResourceConfig::from_value`:

```yaml
nebartva:
  authority_url: https://nebartva.example.test
  service_id: example
  service_token_file: /run/secrets/nebartva-service-token
  validation_token_file: /run/secrets/nebartva-validation-token
  timeout: 5s
```

Each token comes from exactly one of the inline key and the `_file` key. A
token file must be an absolute path to a regular, non-empty file; one trailing
LF or CRLF is removed. `timeout` is a duration string above `0s` and at most
`30s` (default `5s`). Unknown keys, including `timeout_seconds`, are errors.
Tokens are redacted from `Debug` output and are never serialized.

## Agent requests with axum

```rust
use std::sync::Arc;
use axum::{Router, routing::post};
use nebartva_resource::axum::{NebartvaLayer, Route, callback_router};
use nebartva_resource::{
    Authorizer, Capability, DiscoveryOptions, JsonRpcCall, RequestFacts, ResourceConfig,
    Verified, standing_access_policy,
};
use serde_json::json;

fn app(config: ResourceConfig) -> Router {
    let config = Arc::new(config);
    let authorizer = Arc::new(Authorizer::new((*config).clone()).expect("transport"));
    let layer = NebartvaLayer::new(authorizer)
        .discovery(DiscoveryOptions::default().extra_methods(["prompts/list"]))
        .resolver(|_facts: &RequestFacts, call: Option<&JsonRpcCall>| {
            let vault = call
                .and_then(JsonRpcCall::tool_arguments)
                .and_then(|arguments| arguments.get("vault"))
                .and_then(|vault| vault.as_str());
            Ok(match vault {
                Some(vault) => Route::capability(
                    Capability::new("example.read", json!({ "vault": vault })),
                ),
                None => Route::new(),
            })
        });
    Router::new()
        .route("/mcp", post(|verified: Verified| async move {
            verified.agent_id().to_owned()
        }))
        .layer(layer)
        .merge(callback_router(
            config,
            Arc::new(standing_access_policy("example", "Use the example service.")),
            None,
        ))
}
```

The layer buffers the body (2 MiB by default, `body_limit` up to 16 MiB),
builds the request facts from the original URI (so nested routers bind the
exact target), resolves the route, calls `Authorizer::verify`, replays the
body, and exposes `Verified` as an extension and extractor. A router `nest`ed
under a prefix is classified on its own routes: the layer derives the mount
prefix from the original URI, and `mount_prefix("/ops")` names one axum does
not report. Failures render as
`{"error": "<category>"}` with the specified status; a 403 adds `service`,
`type`, `payload`, and `reason` (the authority's, or the decision policy's
`session_scope_required`, `remaining_ttl_exceeded`, or `standing_refused`).
Every response carries `cache-control: no-store`. `JsonRpcDenialRenderer
{ code, http_status }` renders denials of JSON-RPC calls as JSON-RPC errors
whose message is the category (a notification gets the JSON body); the
framework-neutral `render_json` and `render_jsonrpc` produce the same
responses. `reject_other_credentials(true)` refuses an `Authorization`,
`Cookie`, or `Agent-Session` header sent with the attestation. A usage error
answers 500 `internal_error`, and `body_limit` panics above 16 MiB.

## Core API

The core is framework-neutral:

- `RequestFacts::new(method, target, headers, body)` or `from_request` /
  `from_parts`; `with_digest` for a streamed body authorized by a
  precomputed digest the service already trusts (never one read from the
  attestation). Check the consumed bytes with `DigestVerifier` (or
  `check_body_digest`, or the axum `VerifiedBody`) before any effect; a
  difference is 400 `body_digest_mismatch`.
- `observe(&facts)` returns the attestation and the observed request;
  `observe_with(&facts, attestation, reject_other_credentials)` takes an
  explicit attestation and the credentials check.
- `is_discovery(method, path, body, &DiscoveryOptions)` classifies grant-free
  MCP discovery; `JsonRpcCall::parse` gives resolvers the parsed call.
- `Authorizer::verify(&facts, &VerifyOptions)` returns `Verified`
  (`Authorized(Authorization)` or `Authenticated(Authentication)`).
  `VerifyOptions` sets the `Capability` (target or field subsets), the
  `DecisionPolicy` (`require_session_scope`, `max_remaining_ttl_seconds`,
  `refuse_standing`), the `Mode` (`Auto`, `Authenticate`, `Authorize`), the
  `DiscoveryOptions`, `include_request_channel`, `coverage_detail`,
  `include_session_id`, `attestation` (an explicit attestation instead of
  the header), and `reject_other_credentials`.
  `Authorizer::with_default_capability` replaces `<service_id>.access` for
  calls that name no capability, without disabling discovery, and returns an
  error for an invalid capability. `authorize` and `authenticate` force one endpoint
  (`authenticate_with` takes `include_session_id`); `grant_status` reads
  `GET /v1/grants/{grant_id}` and answers an unknown grant with 404
  `grant_not_found`.
- `include_session_id` (also `Route::include_session_id` for axum) adds the
  raw session ID to `Principal::session_id`, the inbound session for a relayed
  attestation. The authority honours it only for a service whose registration
  sets `expose_session_id`; otherwise the call fails with 500
  `session_id_not_permitted`. A verified service identity is refused even
  there, with 403 `service_identity_http_only`: its session ID is
  synthetic and never disclosed, and a service identity calls the service's
  HTTP API. Without it `session_id` is `None`, and a principal that
  carries one anyway is refused.
- `include_principal_on_denial` (also on `Route`) returns the verified
  principal of a denial as `ResourceError::principal`, for a relay whose
  registration permits it (else 500 `principal_on_denial_not_permitted`).
- `ca_file` in the configuration block (or `ResourceConfig::with_ca_file`)
  adds a PEM bundle to the pinned Mozilla roots (`TRUST_ROOTS_PEM` at
  `TRUST_ROOTS_VERSION`; webpki-roots and the platform store are not used); `Authorizer::new` then builds
  `ReqwestTransport::with_root_certificates(timeout, pem)`, which keeps no
  redirects, HTTPS only, and the bounded body read. `GrantPolicy` takes
  `min_ttl_seconds`, answered with `ttl_out_of_range`.
- `observe` refuses, with 400 `request_invalid` and without calling the
  authority, a binding the authority would refuse: a method that is not 1 to
  16 capital letters, a target that is not 1 to 4096 visible ASCII characters
  starting with `/`, a selected header over 512 bytes, or an idempotency key
  over 256 bytes. `BodyDigest::from_base64url` accepts only the canonical
  encoding of 32 bytes.
- `ResourceError` carries the category, status, reason, capability, and
  policy refusal, and renders the default body with `body()`. A capability
  whose type is not 1 to 128 bytes is 500 `internal_error`.

The authority transport is the `Transport` trait; `ReqwestTransport` verifies
TLS, follows no redirects, and the authorizer enforces the timeout as a total
deadline. Tests inject their own transport and clock (`with_transport`,
`with_clock`).

A replayed attestation (the authority repeating its recorded answer) is 401
`replay_detected` (`ErrorCategory::ReplayDetected`), never 503.

A service identity (`service.<service_id>`) on an MCP path
(`VerifyOptions::discovery` paths, default `/mcp` and `/mcp/`) is 403
`service_identity_http_only` (`ErrorCategory::ServiceIdentityHttpOnly`): MCP
is for agents. `is_service_identity_id` tells the two apart.

## Callbacks

- `check_callback(&config, &headers)` compares `Bearer <validation_token>` in
  constant time.
- `handle_validation` decodes the request strictly (a malformed body is
  answered `{"valid": false, "rejection_code": "request_invalid"}`), runs a
  `ValidationPolicy`, and builds the answer with `build_validation_answer`,
  which refuses (500) answers the authority would reject. A method other
  than `POST` is 405 `method_not_allowed` with `Allow: POST`.
- Policies: `standing_access_policy(service_id, summary)` (rejects with
  `capability_invalid`, `scope_unsupported`, or `request_invalid`; `.title()`
  replaces the default title, and an empty one keeps it),
  `grant_table_policy([(type, GrantPolicy)])` for per-type scopes (default
  both), standing, optional maximum and minimum TTLs (no maximum: no finite
  grants), canonicalizers (`Canonicalizer::Exact`, `function`,
  `with_request`, or async, returning a `Canonical`: a payload, `None` for
  `capability_invalid`, a rejection, or `Unavailable` for 503),
  `canonical_type`, `additional_data`, and approval presets. Both
  constructors return `Result<_, GrantPolicyError>` and refuse an invalid
  row, preset, or table. Any
  `Fn(&ValidationRequest) -> ValidationResult`, and `async_policy` for
  policies that consult live state. A policy that cannot decide returns
  `ValidationResult::Unavailable` (503 `validation_unavailable`).
- `handle_revocation` parses notices leniently and calls an optional
  `RevocationHook`; a failing hook answers 503 `revocation_unavailable` so the
  authority retries.

With axum, `callback_router` mounts both paths; `serve_validation` and
`serve_revocation` serve a custom path such as a legacy route.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
cargo test
```

`tests/conformance.rs` runs every vector in `conformance/resource/` with a
fake authority transport and a frozen clock (540 run, none skipped; a skip
fails the run). That is validation of request
construction and answer handling, not a test against a real authority.

## Releases

The crate shares its version with the other resource packages through
[`RESOURCE_VERSION`](../../RESOURCE_VERSION). It is not tagged in this
repository; pin a commit.
