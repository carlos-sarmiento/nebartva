# Resource service packages

Every Nebartva resource service performs the same two jobs: it authorizes each
agent request online against the authority, and it answers the authority's
grant callbacks. This document specifies the per-language packages that
implement that logic, the extension points that cover the variations services
need, and the shared conformance vectors that every package must pass.

Status: stable. The four packages are at the shared version `1.5.0`;
`1.1.0` made them behave identically, `1.2.0` gave them one pinned trust
store, `1.3.0` made a replayed attestation a clear refusal, `1.4.0` refuses a
service identity on MCP paths, and `1.5.0` classifies MCP paths under a mount
prefix and refuses a service identity's `include_session_id` with 403 (see
[behavior parity](#behavior-parity)). The vectors in
[`conformance/resource/`](../conformance/resource/README.md) are normative.
The Python package [`nebartva-resource`](../python/resource/README.md), the
TypeScript package
[`@oripoto/nebartva-resource`](../typescript/resource/README.md), the Rust
crate [`nebartva-resource`](../rust/nebartva-resource/README.md), and the Go
module [`go/nebartvaresource`](../go/nebartvaresource/README.md) each pass all
of them. The packages are built from source; see [releases](releases.md).

## Scope

In scope, for a service that receives agent requests:

- Per-request authorization: read the `Nebartva-Request` attestation, build the
  observed request, call `POST /v1/request-authorize` (or
  `POST /v1/request-authenticate` for MCP discovery), validate the answer
  strictly, and return the verified principal.
- Grant callbacks: `POST /.well-known/nebartva/validate` and
  `POST /.well-known/nebartva/revocations`.
- The `nebartva` configuration block and its token-file variants.
- Optional grant status reads (`GET /v1/grants/{grant_id}`) for services that
  keep grant state.

Out of scope: minting attestations and requesting grants (the request signer,
`nebartva-http`, agent runtimes, and `client`/`nebartva-client` signer
helpers), relaying
(Ilekun keeps `pkg/nebartvamint`), the authority MCP, legacy `/v1/authorize`
checks with `Agent-Session` tokens, and each service's own local policy.

## Decisions

- One library in four languages, and a release counter: the packages have
  identical capabilities and identical observable behavior: wire requests,
  accepted answers, error categories, rejection codes, statuses, body and
  header fields, defaults, limits, configuration parsing, policy semantics,
  callbacks, transports, and opt-ins. Only the API surface may differ, and
  only to be idiomatic. Every behavior is pinned by a shared vector that every
  package runs with none skipped; a behavioral difference is a
  release-blocking bug, and a capability added to one package lands in all
  four in the same release. The rule also covers the file-transfer libraries.
  All four packages share one version, held in `RESOURCE_VERSION` at the
  repository root. It is not semver: it is a release counter (`1.1`, `1.2`,
  ...), written `x.y.0` because package manifests need three parts, that does
  not encode compatibility. Consumers pin exact versions and read these
  decisions before moving. `1.1.0` is the parity release; the behaviors it
  aligned, and the choices made where this specification was silent, are
  listed under [behavior parity](#behavior-parity). The counter stays on
  major version 1, so the Go module path never gains a `/vN` suffix. Earlier
  per-language lines were retired: Rust `0.1.0` is yanked (it shipped the
  unverified digest reader) and `go/nebartvaresource/go.mod` retracts Go
  `v0.1.x`.
- Identity comes only from the authority's verified principal. No package
  offers an unverified attestation decoder.
- Raw session ID: the verified principal may carry the raw `session_id` the
  agent runtime handed out, for a service whose registration allows it, so a
  service that keys its own records by that ID (for example a job runner that
  keys runs by it) can tie a verified agent call to its record without
  decoding the attestation. A request opts in with `include_session_id`
  (with `include_principal`); the registration flag `expose_session_id`
  defaults to false. Any other service is refused with HTTP 400
  `session_id_not_permitted` rather than answered without it. For a relayed
  attestation the ID is the inbound session's, the one `session_fingerprint`
  is derived from. Shipped in the shared `0.3.0` release of all four
  packages. A service identity has no session at all, so it is never given
  one: see the service-identity bullet below. Every package also accepts the
  authority's 400 refusal `service_identity_http_only` of this opt-in and
  answers it as the 403 of that same category.
- Principal on denials: the verified principal may also be returned on a
  denial, but only to trusted systems such as Ilekun, a relay that also signs
  its own requests, never to every service. A request opts in with
  `include_principal_on_denial` (with `include_principal`). The authority
  honours it only when the calling service's registration sets
  `expose_principal_on_denial` (default false) and the service is a request
  signer with `allow_relay` and the same ID; the registration editor and the
  management tools refuse to set the flag for any other service. Requiring
  both means a registration flag alone can never expose who was denied.
  Otherwise the request is refused with HTTP 400
  `principal_on_denial_not_permitted`. Only a denial after the attestation
  verified carries the principal. Packages surface it as
  `ResourceError.principal`; without the opt-in a principal on a denial stays
  an invalid answer. Shipped in `0.4.0`.
- Also in `0.4.0`: an optional `ca_file` in the configuration block adds a
  PEM bundle of root certificates to the default roots of the authority
  transport, for consumers whose CI runs a TLS fake authority behind a private
  CA; grant tables take `min_ttl_seconds`, refused with `ttl_out_of_range`
  and the policy's `max_ttl_seconds` (the authority's only TTL code); and an
  explicit `"request_channel": null` in an allow is read as absent, matching
  the authority, which omits the member and whose strict decoder reads null as
  empty (Python and TypeScript used to refuse it).
- Stable release: `1.0.0` has exactly the `0.4.0` API.
- One trust store: every package trusts the same root set for the authority,
  from the same source at the same version, instead of each platform's own
  store. The set is one Mozilla CA bundle snapshot, pinned and shipped inside
  each package, so behavior never depends on the container's or runtime's
  store; `ca_file` still adds to it. Shipped in `1.2.0`; see
  [trust roots](#trust-roots).
- A replay is a refusal: an exact replay of an attestation already used used
  to surface as 503 `authority_unavailable`, which tells the caller to retry
  later. Every package now answers it with the non-retryable 401
  `replay_detected`, reusing the authority's own reason code for a replayed
  attestation (request attestation, `replay_detected`). It is 401 like the
  other attestation failures, because only a freshly signed request can
  succeed. A replayed allow (`retry: true`) and a replayed authentication
  (`authenticated: false` with reason `replay_detected`) both map to it; a
  replayed denial stays the recorded 403. Shipped in `1.3.0`.
- MCP is for agents: a Nebartva service identity (`service.<service_id>`, for
  example `service.fossil`) calls another service's HTTP API, never its MCP.
  On a request whose routing path is one of the MCP paths (the discovery
  paths, `/mcp` and `/mcp/` by default), every package refuses a service
  identity's allow or authentication with 403 `service_identity_http_only`,
  after replay detection and before any decision policy. The authority still
  decides grants; the package knows the service's MCP paths, which the
  authority does not. Shipped in `1.4.0`. The same category is the answer
  when the authority itself refuses the caller: a verified service identity
  that asked for `include_session_id` is refused with HTTP 400
  `service_identity_http_only` rather than being handed the synthetic
  `service:<service_id>`, and every package maps that refusal to the 403 with
  no `reason` and no grant fields, the same body the local check produces.
  It is accepted whenever `include_session_id` was requested, on either
  endpoint, and off an MCP path it says the same thing: a service identity has
  no session to expose. Shipped in `1.5.0`; `1.4.0` does not know the reason
  and answers that refusal 503 `authority_unavailable`, so a caller needs both
  the authority change and `1.5.0`. See
  [service identities](service-identities.md).
- A mounted app classifies on its own paths (shipped in `1.5.0`): a service
  mounted under a prefix (`/ops/mcp` behind a mount prefix `/ops`) is the same
  MCP server as bare `/mcp`, and the app's own router strips the prefix before
  it ever sees a path. MCP-ness and discovery therefore classify on the *routing
  path* (the decoded path with the mount prefix removed), not the full received
  path, in every package, so a prefix-mounted service refuses a service identity
  on `/ops/mcp` and keeps grant-free discovery exactly as it does on `/mcp`. The
  attestation still binds the received target: the raw path, prefix included,
  plus the raw query, unchanged. See [mount prefix](#mount-prefix).
- Every service asks by session. Agent grants keep covering session asks
  through the session fallback; the deprecated explicit `agent` check scope
  is not sent.
- The standard standing validator returns rejection codes instead of a bare
  `{"valid": false}`.
- Other defaults: the Rust crate stays separate from `nebartva-client`; MCP
  listing methods stay per-service extra discovery; token files are checked
  for being a regular, non-empty file, with no owner or mode policy
  (containers run as arbitrary UIDs); a binding that fails local validation
  answers 400.

## Packages and versioning

| Language   | Package                                                    | Source                    | Version                     | Release tag                           |
| ---------- | ---------------------------------------------------------- | ------------------------- | --------------------------- | ------------------------------------- |
| Python     | `nebartva-resource` (import `nebartva_resource`)           | `python/resource/`        | shared (`RESOURCE_VERSION`) | `nebartva-resource-python-v<version>` |
| TypeScript | `@oripoto/nebartva-resource`                               | `typescript/resource/`    | shared (`RESOURCE_VERSION`) | `nebartva-resource-npm-v<version>`    |
| Rust       | `nebartva-resource`                                        | `rust/nebartva-resource/` | shared (`RESOURCE_VERSION`) | `nebartva-resource-rust-v<version>`   |
| Go         | `github.com/carlos-sarmiento/nebartva/go/nebartvaresource` | `go/nebartvaresource/`    | shared (`RESOURCE_VERSION`) | `go/nebartvaresource/v<version>`      |

The four packages share one version, currently `1.5.0`, held in
`RESOURCE_VERSION` at the repository root. It is a release counter, not semver:
each release takes the next `1.y.0`, and the number says nothing about
compatibility, so consumers pin exact versions and read the
[decisions](#decisions) before moving. Each manifest repeats it and CI fails
when one disagrees (`scripts/resource_versions.py check`). A change to any
package bumps the shared version and releases all four.

The Python, TypeScript, and Rust packages are not published to PyPI, npm, or
crates.io; build them from this repository. Go consumers require the module at
its release tag, fetched from GitHub. See [releases](releases.md).

Go is a nested module with its own `go.mod` and no third-party dependencies.
Importing a package from the root module would pull the authority's
requirements (SQLite, mcp-go v1.3.0, the MCP go-sdk v1.8.0) into every
consumer's module graph, where minimal version selection would raise
consumers' own MCP SDK versions, and its version line would be coupled to the
server's commits. The nested module's tags follow the shared resource
package version instead. It does not import the root module's `internal/`
packages; the conformance vectors keep its wire types aligned instead. The
module's [README](../go/nebartvaresource/README.md) maps this specification to
the Go API and documents releases.

The Rust crate is separate from `nebartva-client` 0.2.0, which stays the
semver signer client. Its version is the shared resource release counter; a
calendar line was never an option for Cargo, which sorts a `-N` suffix as a
pre-release below the base version and never selects it for a plain
requirement. Because the counter does not encode compatibility, consumers pin
the exact version (`=1.5.0`) rather than a caret requirement.

## Wire contract

The packages implement exactly the authority behavior documented in
[request attestation](request-attestation.md) and the
[README](../README.md#authenticated-mcp-discovery). The normative points are:

1. Attestation: exactly one non-empty `Nebartva-Request` header, passed to the
   authority byte for byte and never decoded for identity. Missing is
   `attestation_required`; empty, repeated, padded, containing a comma (a
   compact JWS has none, and some frameworks join repeated headers with one),
   or longer than 64 KiB (65536 UTF-8 bytes) is `headers_invalid`. An explicit
   attestation passed per call (for one attestation per needed grant)
   replaces the header and gets the same checks; an empty one is
   `attestation_required`. With `reject_other_credentials`, an
   `Authorization`, `Cookie`, or `Agent-Session` header is `headers_invalid`,
   checked after `attestation_required` and before the other header checks.
2. Observed request: `method`; `path_query` is the request target exactly as
   received (raw path, then `?` and the raw query when the query is non-empty,
   never the decoded path); `headers` holds `content-type` and
   `idempotency-key` when present, each at most once and not empty or padded;
   `body_sha256` is the unpadded base64url SHA-256 of the exact body bytes
   (zero bytes when empty); `idempotency_key` repeats the header when present.
3. Discovery: a `POST` to an MCP path (`/mcp`, `/mcp/` by default), matched on
   the routing path (see [mount prefix](#mount-prefix)), whose body is one
   JSON-RPC 2.0 object (no batch, no duplicate member at any depth, only
   `jsonrpc`, `id`, `method`, `params`, with `params` an object when present)
   whose method is `initialize`, `server/discover`, `tools/list`,
   `skills/list`, `ping`, `notifications/initialized`, or `resources/read` of a
   `skill://` URI. A request whose body is given as a precomputed digest is
   never discovery, even when the digest is of an empty body. A per-call
   capability always authorizes; an authorizer's default capability does not
   disable discovery. Discovery calls `/v1/request-authenticate` with
   `version: nebartva.request-authentication.v1`, the attestation, the
   observed request, and `include_principal: true` (and
   `include_session_id: true` with that opt-in).
4. Authorization: everything else calls `/v1/request-authorize` with
   `version: nebartva.request-authorization.v1`, the attestation, the observed
   request, `capability: {type, payload, scope: "session"}` (the per-call
   capability, else the authorizer's default capability, else
   `<service_id>.access` with `{resource: <service_id>}`; a type outside 1 to
   128 bytes or a payload that is not strict JSON is a usage error and the
   authority is not called), `operation:
   {operation_id: <idempotency key>}` or `{}`, and `include_principal: true`
   (and `include_session_id: true` or `include_principal_on_denial: true`
   with those opt-ins). Packages do not send `allow_agent_fallback`; the
   authority ignores it.
5. Answer validation, with the local clock as `now`:
   - Authorization: `version` matches; `allowed` and `retry` are booleans;
     `expires_at` is present and null or an integer. An allow needs a non-empty
     string `grant_id`, `scope` of `session` or `agent`, no `reason`,
     `expires_at` null or after `now`, and a valid principal. A valid allow
     with `retry: true` is the authority repeating its recorded decision for
     an exact replay of an attestation already used: it is 401
     `replay_detected` (no reason), refused before any decision policy. An
     invalid allow stays 503 whatever `retry` says. A denial
     must not carry a principal unless the request set
     `include_principal_on_denial`, and maps to 403. Its `reason` is surfaced
     only when it is a string matching `^[a-z0-9_]{1,64}$`; anything else is
     dropped, never echoed.
   - Authentication: `version` matches; `authenticated` and `retry` are
     booleans. `authenticated: false` with reason `replay_detected` (the
     authority's answer to an attestation already used) is 401
     `replay_detected`; any other `authenticated: false` maps to 401
     (`identity_invalid`, whose error value carries a `reason` under the same
     grammar; the 401 body never does). Success needs a valid `agent_id`
     equal to the principal's, an integer `expires_at` after `now`, no
     `reason`, and a valid principal; with `retry: true` it is also 401
     `replay_detected`.
   - Unknown or unrequested members are ignored; they never grant anything.
     Packages with `strict_json` reject duplicate members.
   - With `include_session_id` or `include_principal_on_denial`, a 400 answer
     of the endpoint's version with `allowed` or `authenticated` false, no
     principal, and the matching reason `session_id_not_permitted` or
     `principal_on_denial_not_permitted` is that category (500): the service
     may not have the opt-in. With `include_session_id` requested,
     `service_identity_http_only` is also such a refusal: the caller verified
     as a service identity, which has no session, and the answer is the 403 of
     that category with no `reason`. Any other reason on a 400, and that
     reason on a request that did not ask for the opt-in, is an invalid answer
     (503).
   - With `include_principal_on_denial`, a denial may carry a valid principal,
     surfaced on the 403 as `ResourceError.principal`; a denial without one is
     still a plain 403.
   - With `include_request_channel`, an absent or null `request_channel` is no
     channel; otherwise it must match the authority's grammar
     `^[a-z][a-z0-9]{0,31}(-subagent)?:[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
   - With `response_detail: coverage`, `covered_by` (`session` or `agent`),
     `standing`, and `overridden` (booleans) are all present or all absent; a
     null member counts as absent, and a partial or mistyped set is invalid.
     Without the opt-in the members are ignored.
   - Service identities: an agent ID starting with `service.` is a Nebartva
     service identity. When the request's routing path (see
     [mount prefix](#mount-prefix)) is one of the MCP paths (`verify` uses the
     route's `DiscoveryOptions.paths`; the direct
     `authorize` and `authenticate` calls always use the defaults), a valid
     allow or successful authentication of a service identity is 403
     `service_identity_http_only`, checked after
     `replay_detected` and before any decision policy. A denial is unchanged:
     it carries no principal unless requested.
   - Any other status than 200, a redirect, a transport error, a body over
     64 KiB, invalid JSON, or a failed check is `authority_unavailable` (503).
6. Principal: exactly `agent_id`, `runtime_id`, `session_fingerprint`, and
   optional `relay_id`, plus `session_id` exactly when the request set
   `include_session_id`. `agent_id` is `[a-z0-9][a-z0-9_-]{0,63}` or an issuer
   ID `[a-z0-9][a-z0-9_-]{0,62}\.[a-z0-9-]{1,64}`; `runtime_id` is
   `[a-z0-9][a-z0-9_-]{0,63}`; `session_fingerprint` is a non-empty string;
   `session_id` is a non-empty string of at most 512 UTF-8 bytes. A
   `session_id` that was not requested, or a requested one that is missing, is
   invalid.
7. Callbacks: the `Authorization` header must equal
   `Bearer <validation_token>`, compared in constant time over SHA-256 digests
   of both values; any other value, a missing, repeated, or padded header, or
   the service token is 401. The validation answer is a 200
   `application/json` body that the authority decodes strictly (see
   [validation answers](#validation-answers)). A revocation is acknowledged
   with 204.

## Configuration

The configuration block, decoded from the consumer's YAML:

```yaml
nebartva:
  authority_url: https://nebartva.example.test
  service_id: example
  service_token: <secret>            # or service_token_file: /abs/path
  validation_token: <secret>         # or validation_token_file: /abs/path
  timeout: 5s                        # duration; above 0s, at most 30s
  ca_file: /abs/path/ca.pem          # optional extra roots for the authority
```

Rules (vectors in `config.json` and `duration.json`):

- Unknown keys are errors, including the retired `timeout_seconds`.
- `authority_url` is `https`, has a host, and has no credentials, query, or
  fragment. A path prefix is kept; endpoints are appended after one trailing
  `/` is removed.
- `service_id` matches `[a-z0-9][a-z0-9_-]{0,63}`.
- Each token comes from exactly one of the inline key and the `_file` key. A
  token is 32 to 4096 visible ASCII characters. A token file is read once at
  load from an absolute path; one trailing LF or CRLF is removed and nothing
  else is trimmed.
- `timeout` is a duration string (`^(0|[1-9][0-9]*)(ms|s|m|h|d)$`), default
  `5s`, above `0s` and at most `30s`.
- `ca_file`, when set, is an absolute path to a regular, non-empty file of at
  most 1 MiB holding at least one PEM `CERTIFICATE` block, each of which must
  decode. It is read once at load, and its certificates are added to, never
  replacing, the pinned [trust roots](#trust-roots) of the authority
  transport. Every block must be an X.509 certificate. The transport keeps
  its other rules: TLS verified, HTTPS only, no redirects, bounded answers.
- Secrets are redacted from every string, debug, and serialized
  representation of the configuration.

Each language exposes a loader from a decoded mapping (`load_config` /
`LoadConfig` / `ResourceConfig::from_value` / `loadConfig`) and a
schema-friendly type for services that embed the block in a larger model
(a Pydantic model in Python, a `yaml.v3`-decodable struct in Go, a serde type
in Rust, a Zod schema in TypeScript).

## API

The surface is the same in every language; names follow each language's
conventions. Signatures below are language-neutral.

### Core

```text
ResourceConfig       authority_url, service_id, service_token*, validation_token*, timeout
RequestFacts         method, target (raw path + query), path (decoded, routing only),
                     mount_prefix (the prefix the app is mounted under, if any),
                     headers (multi-valued), body bytes | body_sha256
Capability           type, payload, allow_target_subset?, allow_field_subset?
Principal            agent_id, runtime_id, session_fingerprint, relay_id?, session_id?
Authorization        principal, grant_id, scope, expires_at | null,
                     request_channel?, coverage? {covered_by, standing, overridden}
Authentication       principal, expires_at
Verified             Authorization | Authentication  (with kind)
DecisionPolicy       require_session_scope?, max_remaining_ttl_seconds? (>= 1), refuse_standing?
DiscoveryOptions     paths (default /mcp, /mcp/), extra_methods, get_is_discovery?
ResourceError        status, category, reason? (authority or policy reason), capability?,
                     principal? (a denial's, with include_principal_on_denial)

observe(facts, attestation?, reject_other_credentials?)
    -> (attestation, ObservedRequest)                       pure
routing_path(path, mount_prefix?) -> path                    pure
is_discovery(method, routing_path, body, DiscoveryOptions) -> bool  pure
parse_duration(text) -> duration                            pure
load_config(mapping) -> ResourceConfig

Authorizer(config, transport?, default_capability?)
  .verify(facts, options) -> Verified
      options: capability?, policy?, discovery? (auto | authenticate | authorize),
               discovery_options?, include_request_channel?, response_detail?,
               include_session_id?, include_principal_on_denial?,
               attestation?, reject_other_credentials?
  .authorize(facts, capability?, policy?, ...) -> Authorization   (never discovery)
  .authenticate(facts, include_session_id?, attestation?,
                reject_other_credentials?) -> Authentication   (identity only)
  .grant_status(grant_id) -> GrantStatus                          (optional module)
```

`verify` is the framework-agnostic core: it observes, classifies, calls the
authority, validates, applies the decision policy, and returns the verified
principal or raises `ResourceError`. It holds no per-request state and makes no
retries; each attestation is single-use. The transport is injectable for
tests, follows no redirects, verifies TLS, and enforces the timeout as a total
deadline.

Language specifics:

- Python: `async` methods on HTTPX; Pydantic v2 config model. Both are already
  dependencies of every Python consumer.
- Go: `context.Context` first; `Option` functions for per-call options;
  standard library only (`net/http`, `crypto/subtle`, `encoding/json`).
  `Config` decodes from YAML through the `UnmarshalYAML(func(any) error)`
  callback that yaml.v2 defines and yaml.v3 honors, so the module needs no
  YAML dependency. The grant option type is `GrantOption`, because `Option`
  is the per-call option function.
- Rust: `async` on reqwest (default feature) behind a small transport trait;
  `http::Request<Bytes>` facts; no `Debug` on secret-bearing values.
- TypeScript: global `fetch` (Node.js 22.12 or later, or Bun) and
  `node:crypto`; ESM with typed results; no runtime dependencies (Hono and Zod
  are optional peers of the `/hono` and `/zod` subpaths).

### Framework adapters

Adapters only translate a framework request into `RequestFacts`, buffer and
replay the body, and render errors. Each language ships the adapters its
consumers use:

| Language   | Adapter                                       | Consumers                                                  |
| ---------- | --------------------------------------------- | ---------------------------------------------------------- |
| Python     | ASGI middleware and callback ASGI app         | Every Python service (FastAPI, Starlette, FastMCP)         |
| Python     | FastAPI dependency returning `Verified`       | FastAPI routes that choose a capability per route          |
| Go         | `net/http` middleware and callback handlers   | Every Go service                                           |
| Rust       | axum (`tower` layer, callback router)         | axum services, including callback-only ones                |
| TypeScript | Hono middleware and callback routes           | Hono services                                              |
| TypeScript | `node:http` helpers                           | Plain Node.js services                                     |

The middleware buffers bodies up to a per-route limit (default 2 MiB,
configurable up to the authority's 16 MiB), answers 413 above it, replays the
body to the application, and exposes `Verified` through the request context
(`scope["state"]`, `context.Context`, axum extensions, Hono context). A route
selects its capability and policy through a resolver callback that receives
the facts and the parsed JSON-RPC call, so per-tool capabilities need no
second body parse. MCP denials can be rendered as JSON-RPC errors by a
pluggable renderer.

### Mount prefix

A service mounted under a prefix answers `/ops/mcp` while its own router sees
`/mcp`: Starlette and FastAPI set `scope["root_path"]` to `/ops` and keep the
full path in `scope["path"]`, an axum `nest` hands the inner router a stripped
URI, and a Hono sub-app mounted at `/ops` sees the stripped path too. Every
package classifies MCP-ness and discovery on the **routing path**, the decoded
path with the mount prefix removed, so a mounted MCP server behaves exactly
like one mounted at the root. What the authority binds never changes: the
observed request's `path_query` is the received target, prefix included, with
the raw query. Classification is the only thing that reads the prefix.

Where a framework already reports the routed path, the adapter classifies on
what that report says the inner router sees. The axum adapter reads the pair
`nest` leaves behind - `OriginalUri` for the target and the inner URI for the
route - and derives the prefix from the two, so classification stays on the
decoded path as in every other package. The mount root is the case worth
spelling out: a nested router's root route is written `/`, and axum hands the
handler that synthetic `/` rather than the mounted path, so `/ops` with `/`
left names the prefix `/ops`. Inferring a literal suffix there finds no
segment boundary and would classify the request on the external path, costing
a server whose MCP endpoint is its router's own root its grant-free discovery.

`RequestFacts` carries the prefix as its own field, separate from `path`, and
each package exposes the strip as a pure function:

- `routing_path(path, mount_prefix?)`: with no prefix (absent, empty, or `/`),
  `path` unchanged. Otherwise the prefix is reduced to one leading `/` with no
  trailing `/`. When `path` equals the prefix, the routing path is `/`. When
  `path` starts with the prefix and the next character is `/`, the routing path
  is what follows that `/`. Anything else leaves `path` unchanged: a prefix
  that does not match is a wiring mismatch, not a client error, and it never
  strips a partial segment, so `/opsmcp` under prefix `/ops` routes as
  `/opsmcp`.

Where the framework supplies the prefix, the adapter takes it automatically;
where it does not, the service sets it once on the adapter or on the facts:

| Language   | Where the mount prefix comes from                                                         |
| ---------- | ----------------------------------------------------------------------------------------- |
| Python     | `RequestFacts.from_asgi` reads `scope["root_path"]`, which Starlette and FastAPI set      |
| Go         | `MiddlewareOptions.MountPrefix`, or `RequestFacts.MountPrefix` for a hand-built request   |
| Rust       | `NebartvaLayer::mount_prefix`, `RequestFacts::with_mount_prefix`                          |
| TypeScript | The adapter's `mountPrefix` (Hono `nebartva`, `verifyNodeRequest`), or `RequestFacts`     |

The prefix is deployment configuration and is never taken from a client
header: `X-Forwarded-Prefix` and friends are attacker-controlled, and honoring
one would let a caller move a request onto or off the MCP paths.
`is_discovery` still takes a path argument, the routing path, and never reads
a prefix, so a caller that has already routed has nothing to strip.

The strip reaches the classification sites and nothing else, which is a
deliberate boundary rather than an oversight. A path the service wants treated
as unauthenticated is still configured as the framework sees it: the Python
middleware's `public_paths` and its two callback paths keep matching the full
received path, as do the callback handlers of the other adapters. Moving them
onto the routing path would silently re-classify paths that already-deployed
services list today, which is a behavior change to pin separately or not at all.

### Callback handlers

```text
check_callback(config, headers) -> ok | ResourceError(401, callback_unauthorized)

ValidationRequest   agent_id, session_fingerprint, type, payload,
                    requested {scope, standing, ttl_seconds?}      (strict decode)
ValidationResult    Accept {canonical_type, canonical_payload,
                            display {title, summary},
                            approval_options[], additional_data?}
                  | Reject {code?, max_ttl_seconds?}
validation_handler(config, policy: ValidationRequest -> ValidationResult)
standing_access_policy(service_id, summary, title?)    built-in policy
grant_table_policy({type: GrantPolicy})                built-in policy
GrantPolicy         payload | canonicalizer, title, summary, scopes?, standing?,
                    max_ttl_seconds?, min_ttl_seconds?, approval_options?,
                    canonical_type?, additional_data?

RevocationNotice    grant_id, revoked_at? (unix seconds), reason?
revocation_handler(config, on_revocation?: RevocationNotice -> void)
```

Validation handler order: method `POST` (else 405 `method_not_allowed`),
callback credential (401, before the body is read), body at most 64 KiB (413
`request_too_large`), strict decode, policy, then the answer builder. The
strict decode requires one JSON object without duplicate members, exactly the
five members, a valid agent ID, a non-empty fingerprint and type, and a valid
requested option (`scope` and boolean `standing`; standing only at `agent`
scope without `ttl_seconds`; finite with `ttl_seconds` from 1 to 31536000).
Anything else is answered `{"valid": false, "rejection_code":
"request_invalid"}` before the policy runs.

### Validation answers

The builder turns a policy result into the wire answer and refuses (as a
service programming error, 500) anything the authority would reject, so a
policy bug is caught at the service instead of surfacing as
`validation_invalid` at approval time:

- `requested_option` is always the request's own option, echoed unchanged.
- `canonical_type` is 1 to 128 bytes; `display.title` 1 to 160;
  `display.summary` 1 to 1000; `canonical_payload` is JSON.
- At most 8 approval options (production `maximum_approval_options`). Each
  has a 1 to 80 byte label; is standing only at `agent` scope and without a
  TTL, or finite with `ttl_seconds` from 1 to 31536000; and differs from the
  requested option and from every other option.
- A rejection is a bare `{"valid": false}` or carries `rejection_code` from
  `request_invalid`, `scope_unsupported`, `standing_unsupported`,
  `capability_invalid`, or `ttl_out_of_range`; only the last carries
  `max_ttl_seconds` (1 to 31536000), and it requires it.

`standing_access_policy` accepts what today's canonical answer accepts: the
request must be `<service_id>.access` with payload `{resource: <service_id>}`
and `requested == {scope: agent, standing: true}`; the answer has no approval
options and the title `<service_id> access`. Per the decisions above, every
refusal carries a rejection code: another type or payload (including an extra
payload member) is `capability_invalid`, a session request
`scope_unsupported`, a finite agent request `request_invalid` (no code
describes "standing only"), and a malformed body `request_invalid` (see the
handler order).

`grant_table_policy` covers the per-type tables services hand-roll today
(vectors in `grant-table.json`). Each entry has:

- `payload`: an exact JSON value the request must equal, or a canonicalizer
  that receives the payload and the whole validation request, may be
  asynchronous, and returns the canonical payload, a rejection, or no payload
  (`capability_invalid`). A canonicalizer that fails (raises, throws, or
  returns an error) is a policy failure: 503 `validation_unavailable`, so the
  authority retries.
- `title` and `summary`: static, or derived from the canonical payload and the
  request.
- `scopes`: the accepted grant scopes; default both. An empty set is a
  construction error.
- `standing`: whether a standing agent grant is accepted; default false.
- `max_ttl_seconds`: optional, 1 to 31536000. Absent means the entry offers no
  finite grant, and a finite request is `request_invalid`.
- `min_ttl_seconds`: optional, 1 to the maximum; it needs a maximum. A finite
  request outside the bounds is `ttl_out_of_range` with the maximum, the
  authority's only TTL code.
- `approval_options`: at most 8 presets, each valid and permitted by the
  entry's scope, standing, and TTL rules, without duplicates. The preset equal
  to the requested option is dropped at answer time.
- `canonical_type` (default the requested type) and `additional_data` (static
  or derived).

Evaluation order: unknown type (`capability_invalid`), payload
(`capability_invalid` or the canonicalizer's rejection), scope
(`scope_unsupported`), standing (`standing_unsupported`), then the finite
rules. Construction refuses (with the language's error, never a panic, a
clamp, or a silently dropped value) an empty table, an entry that accepts
nothing (no standing and no maximum), an out-of-range or misordered bound,
an empty scope set, and any invalid, unpermitted, or duplicate preset or more
than 8. `standing_access_policy` refuses an invalid service ID or an empty
summary at construction; an empty title selects the default title.

### Revocation handling

Order: method `POST` (else 405 `method_not_allowed`), callback credential (401,
before the body is read), body at most 16 KiB (413), then lenient parsing: a
JSON object, without duplicate members, with a non-empty string `grant_id`;
`revoked_at` absent, null, an integer, or an RFC 3339 string; `reason` absent,
null, or a string; unknown members ignored. Anything else is 400
`revocation_invalid`. The optional hook receives the notice; 204 is returned
once it returns. A hook failure answers 503 `revocation_unavailable` so the
authority retries. Services without grant state pass no hook.

## Extension points

| Extension                                                      | Mechanism                                                                      |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| Per-request capability                                         | `capability` option or adapter resolver                                        |
| Capability derived from tool arguments                         | Resolver receives the parsed JSON-RPC call                                     |
| Target and field subsets                                       | `Capability.allow_target_subset`, `allow_field_subset`                         |
| "Agent fallback" (no-op today)                                 | Not sent. Session asks already fall back to agent grants                       |
| Refuse agent coverage (`allow_agent_fallback=False`)           | `DecisionPolicy.require_session_scope` (403)                                   |
| Cap remaining lifetime                                         | `DecisionPolicy.max_remaining_ttl_seconds` (403)                               |
| Refuse standing allows                                         | `DecisionPolicy.refuse_standing` per capability (403)                          |
| Extra discovery methods                                        | `DiscoveryOptions.extra_methods`                                               |
| Extra or replaced MCP paths                                    | `DiscoveryOptions.paths`                                                       |
| GET stream on an MCP path as discovery                         | `DiscoveryOptions.get_is_discovery` (empty body only)                          |
| Force authenticate-only or authorize                           | `discovery` option on `verify`                                                 |
| Precomputed or streamed body digest                            | `RequestFacts.body_sha256` and a digest verifier (`body_digest_mismatch`, 400) |
| Streamed upload without a trusted digest                       | Buffer the bounded body and hash the observed bytes; no claimed-digest reader  |
| Full verified context                                          | `Authorization` carries principal, grant ID, scope, expiry                     |
| Originating request channel                                    | `include_request_channel` option                                               |
| Raw session ID (registration `expose_session_id`)              | `include_session_id` option; `Principal.session_id`                            |
| Principal on denials (relay with `expose_principal_on_denial`) | `include_principal_on_denial` option; `ResourceError.principal`                |
| Minimum finite TTL                                             | `GrantPolicy.min_ttl_seconds`                                                  |
| Authority behind a private CA (CI fakes)                       | `ca_file` in the configuration block                                           |
| Coverage detail                                                | `response_detail: coverage` option                                             |
| Denial hints                                                   | `ResourceError` carries capability and authority reason; renderer hook         |
| Custom validation shapes, scopes, TTLs, options, rejections    | `validation_handler(policy)`, `grant_table_policy`                             |
| Validation that consults live state                            | Policy is an arbitrary async callable                                          |
| Revocation hook                                                | `revocation_handler(on_revocation)`                                            |
| Grant status reads                                             | `Authorizer.grant_status`                                                      |
| Several grants on one request                                  | Call `authorize` once per attestation and capability                           |
| Reject `Authorization` alongside the attestation               | Adapter option `reject_other_credentials`                                      |
| Token files                                                    | `service_token_file`, `validation_token_file`                                  |
| Service-owned alternatives (trusted proxy, bearer tokens)      | Outside the package; the service chooses before calling `verify`               |

Deviations that the packages intentionally do not carry, because they break
relays or weaken the contract: decoding the attestation for identity or the raw
session ID (a service that needs the raw session ID takes it from the verified
principal instead),
dropping the allow's scope check, and the deprecated `agent` check scope.

## Error mapping

| Category                            | Status | When                                                                         |
| ----------------------------------- | ------ | ---------------------------------------------------------------------------- |
| `attestation_required`              | 401    | No `Nebartva-Request` header                                                 |
| `headers_invalid`                   | 401    | Attestation or selected header empty, repeated, or padded                    |
| `identity_invalid`                  | 401    | `/v1/request-authenticate` answered `authenticated: false`                   |
| `replay_detected`                   | 401    | The attestation was already used (an exact replay); sign a fresh request     |
| `grant_required`                    | 403    | Authority denial, or an allow refused by the route's decision policy         |
| `authority_unavailable`             | 503    | Transport failure, timeout, non-200, redirect, oversized or malformed answer |
| `request_too_large`                 | 413    | Body over the route's buffering limit, or a validation callback over 64 KiB  |
| `request_incomplete`                | 400    | The client disconnected or the body could not be read                        |
| `request_invalid`                   | 400    | The binding fails local validation (see below); the authority is not called  |
| `callback_unauthorized`             | 401    | Callback credential missing, malformed, or wrong                             |
| `revocation_invalid`                | 400    | Revocation body is not a valid notice                                        |
| `revocation_too_large`              | 413    | Revocation body over 16 KiB                                                  |
| `validation_response_invalid`       | 500    | A validation policy produced an answer the authority would reject            |
| `grant_not_found`                   | 404    | `grant_status` for a grant the authority does not know                       |
| `revocation_unavailable`            | 503    | The revocation hook failed; the authority retries                            |
| `method_not_allowed`                | 405    | A callback request whose method is not `POST` (with `Allow: POST`)           |
| `body_digest_mismatch`              | 400    | A streamed body differs from the precomputed digest it was authorized with   |
| `validation_unavailable`            | 503    | A validation policy failed (for example, live state unavailable)             |
| `session_id_not_permitted`          | 500    | `include_session_id` from a service whose registration does not permit it    |
| `principal_on_denial_not_permitted` | 500    | `include_principal_on_denial` from a service that is not a permitted relay   |
| `service_identity_http_only`        | 403    | A service identity on an MCP path, or one asking for `include_session_id`    |
| `internal_error`                    | 500    | An adapter caught a usage error or an unexpected failure (no detail)         |
| `config_invalid`                    | n/a    | Startup: the configuration block is invalid                                  |

Local binding validation mirrors the authority's own, so a package never
refuses a binding the authority would accept (`contracts/` checks every such
vector against the authority): the method is 1 to 16 ASCII capital letters;
the observed `path_query` is 1 to 4096 visible ASCII characters, starts with
`/`, has no `#`, and every `%` is followed by two hex digits; a selected header
value is at most 512 bytes; the idempotency key is at most 256 bytes; and the
body digest is the canonical unpadded base64url encoding of 32 bytes. Header
checks (`headers_invalid`, 401) run first.

Default error bodies are JSON (`{"error": "<category>"}`); a 403 adds the
non-secret `service`, `type`, `payload`, and `reason` so an agent can request
the exact grant. The `reason` is the authority's (under the reason grammar)
or, for an allow refused by the decision policy, the rule:
`session_scope_required`, `remaining_ttl_exceeded`, or `standing_refused`.
Every response a package writes, callbacks included, carries
`content-type: application/json` (except the empty 204) and
`cache-control: no-store`. Error values never contain tokens, attestations,
request bodies, or authority response bodies.

The JSON-RPC renderer answers a denial of a call that has an `id` member
(including `"id": null`) with `{"jsonrpc": "2.0", "id", "error": {"code",
"message": <category>, "data": <default body>}}`, with a configurable code
(default `-32001`) and an optional HTTP status override (default the
denial's status). A notification, a batch, or a body that is not one call
gets the default JSON body.

## Limits and timeouts

| Item                                   | Limit                                                   |
| -------------------------------------- | ------------------------------------------------------- |
| Authority call                         | `timeout` (default 5s, at most 30s), total, no retries  |
| Authority answer                       | 64 KiB                                                  |
| Buffered request body                  | 2 MiB default per route, at most 16 MiB; else digest    |
| `Nebartva-Request` header              | At most 64 KiB (65536 UTF-8 bytes); larger is refused   |
| Validation callback body               | 64 KiB                                                  |
| Revocation callback body               | 16 KiB                                                  |
| Token value                            | 32 to 4096 visible ASCII characters                     |

Servers in front of a resource must allow request headers of at least 64 KiB so
a relayed attestation fits.

## Security invariants

- Identity comes only from the authority's verified `principal`, never from
  decoding the attestation; a relayed attestation does not carry it.
- Every protected operation gets a fresh online decision immediately before the
  resource boundary; allows are never cached or reused, and a cached decision
  never substitutes for an outage.
- Every failure denies: missing configuration, transport errors, timeouts,
  redirects, unexpected statuses, malformed or oversized answers, clock
  failures, invalid principals.
- The observed request is computed from the bytes the service actually
  received. A precomputed digest is allowed only when the service already
  trusts it, then hashes the bytes it consumes and aborts before any effect on
  a mismatch (`body_digest_mismatch`). No package reads a digest, or anything
  else, out of the attestation.
- The service token authenticates only calls to the authority; the validation
  token authenticates only callbacks. Both are compared and stored as secrets;
  callback comparison is constant-time.
- Discovery never covers data, effects, or batches; an explicit capability is
  always authorized even when the body looks like discovery.
- Packages never log or echo attestations, tokens, request bodies, or answers.
- Local policy still applies after an allow: `resource local policy AND fresh
  Nebartva allow`.

## Behavior parity

The four packages are one library in four languages (`AGENTS.md`). Their API
surfaces differ only to be idiomatic: naming case, keyword arguments
(Python), option objects (TypeScript), builders (Rust), functional options
(Go), and each language's error types. Everything observable is the same and
is pinned by a vector. The `1.1.0` release aligned the following behaviors;
where this specification was silent, the safest choice was taken and is
recorded here.

- Attestation: a comma or more than 65536 UTF-8 bytes is `headers_invalid`
  everywhere (only TypeScript refused a comma; sizes were counted in
  characters or UTF-16 units). Every package accepts an explicit per-call
  attestation (only Go had one).
- Other credentials: `reject_other_credentials` refuses `Authorization`,
  `Cookie`, and `Agent-Session`, in the core after `attestation_required`
  (Python, Go, and Rust refused only `Authorization`, in the adapter).
- Default capability: every authorizer takes a default capability (only
  TypeScript had one). It does not disable discovery.
- Discovery: a precomputed digest is never discovery (Python and Go
  classified an empty-body digest).
- Capability: the type is 1 to 128 bytes and the payload strict JSON, checked
  before the authority is called; a violation is a usage error (Python
  `ValueError`, TypeScript `TypeError`, Go a plain error, Rust
  `internal_error`), which adapters answer with 500 `internal_error`.
- Adapters answer any unexpected failure with 500 `{"error":
  "internal_error"}` (TypeScript answered 503 `authority_unavailable`; Python
  let it escape to the server).
- Decision policy: a refusal is 403 `grant_required` with `reason`
  `session_scope_required`, `remaining_ttl_exceeded`, or `standing_refused`,
  in the error value and the body (Python named the rule in `refused_by`
  only, as `require_session_scope`, `max_remaining_ttl_seconds`, and
  `refuse_standing`; Rust used `remaining_ttl_too_long` in a `policy` body
  member). Python's `refused_by` keeps the same names. Standing means
  `expires_at` is null (Go also used the coverage detail). The checks run in
  that order. `max_remaining_ttl_seconds` is at least 1, else a usage error;
  in Go the zero value means unset.
- Reasons: an authority reason is surfaced on a 403, and on the
  `identity_invalid` error value, only when it matches `^[a-z0-9_]{1,64}$`
  (Rust applied the grammar; the others echoed any string).
- Coverage detail: all three members or none, null counting as absent.
- Request channel: the authority's grammar (Python and Rust accepted a looser
  one).
- Renderers and headers: as in [error mapping](#error-mapping); Rust used a
  prose JSON-RPC message, TypeScript and Go answered notifications with a
  JSON-RPC error, only Python and TypeScript had a status override, and Rust
  and Python's callbacks lacked `cache-control: no-store`.
- Grant tables and standing access: as in
  [validation answers](#validation-answers). Before, the default scopes, the
  meaning of an absent maximum, the evaluation order, canonicalizer inputs and
  failures, preset handling, and invalid rows all differed by language, and
  Rust and Go clamped or dropped invalid values instead of refusing them.
- `ca_file`: every block must be an X.509 certificate (Rust checked only the
  PEM encoding).
- A buffered body limit above 16 MiB is refused when the adapter is built
  (Rust accepted it). Go and Rust panic there, as for other adapter wiring
  errors.

Mount prefix ([see the rule](#mount-prefix)) is one rule implemented in each
language, not a framework convention each package reinterprets: the strip lives
in the core as a pure `routing_path`, is applied only to the classification
sites (MCP-ness, discovery, and the route resolver path), and never to the
observed request or the attestation. `is_discovery` takes a routing path in
every language, so a caller that already routed passes its own path and gets
the same answer as a caller that did not.

Language-specific representation, which does not change behavior:

- Go's zero value means unset: a zero `MaxTTLSeconds`, `MinTTLSeconds`, or
  `MaxRemainingTTL`, or an empty title, cannot be told apart from an absent
  one. The vectors therefore test out-of-range values with negatives.
- Rust's `ScopeRule` cannot express an empty scope set, so that construction
  error is unrepresentable rather than refused.

Until `1.2.0` each transport started from its platform's own trust store
(Python certifi's bundle through HTTPX, Node.js its bundled roots, Go the
system roots, Rust the webpki-roots crate). `1.2.0` replaced them with one
pinned set; see [trust roots](#trust-roots).

## Trust roots

Every package's authority transport trusts exactly one root set, plus the
`ca_file` roots when configured, and never the platform's, runtime's, or
container's store (`SSL_CERT_FILE`, the system bundle, Node's bundled roots,
and webpki-roots are all ignored):

- Source: the Mozilla CA bundle as extracted by curl from Mozilla's
  `certdata.txt` (the roots Mozilla trusts for TLS servers), snapshot
  [`cacert-2026-11-05.pem`](https://curl.se/ca/cacert-2026-11-05.pem),
  "Certificate data from Mozilla as of Thu Nov 5 2026", 118 certificates,
  SHA-256 `427c064216761a1e72a8b30f0d954d08cb6e4435a82091fb865afd20c8497285`
  (the published `.sha256` agrees).
- Shipped byte for byte in each package: `python/resource/src/nebartva_resource/mozilla_roots.pem`
  (package data), `typescript/resource/src/trust-roots.ts` (the same bytes as
  a string), `rust/nebartva-resource/src/mozilla_roots.pem` (`include_str!`),
  and `go/nebartvaresource/mozilla_roots.pem` (`go:embed`, so the module
  stays dependency-free). Each exposes it as `TRUST_ROOTS_PEM` (Go
  `TrustRootsPEM()`) with the snapshot date `TRUST_ROOTS_VERSION`
  (`TrustRootsVersion`).
- Transports: Python an `ssl` context loaded with only these roots; Node.js
  and Bun `node:https` with `ca` set to them (the global `fetch` transport is
  gone); Go a fresh `x509.CertPool`; Rust reqwest with
  `rustls-tls-manual-roots` and built-in roots disabled.
- Let's Encrypt is in the set: ISRG Root X1 (SHA-256 `96bcec06...08c6`) and
  ISRG Root X2 (`69729b8e...1470`). A certificate from Let's Encrypt YE2
  chains to ISRG Root YE cross-signed by ISRG Root X2, which verifies against
  this bundle alone.
- Why this source: it is the root program every platform store derives from,
  it is published as dated, checksummed snapshots, and one file can be
  shipped identically in all four languages. certifi and webpki-roots repackage
  the same program at their own release cadence, and Node.js ties it to the
  Node.js release, so none of them can give four languages the same version.
  The bundle carries no partial-distrust dates, like certifi and curl.
- Vectors (`trust-store.json`): the bundle's date, hash, and count; ISRG
  Root X1 and X2 are trusted and a synthetic CA is not; an authority issued
  by that CA is refused, accepted once it is in `ca_file`, and still refused
  when `SSL_CERT_FILE` names it.
- Updating: download a newer `cacert-<date>.pem`, check its published
  SHA-256, copy it to the four locations (regenerating the TypeScript
  string), update `TRUST_ROOTS_VERSION`, the vector's `roots`, and this
  section, and release all four packages together.

## Conformance

[`conformance/resource/`](../conformance/resource/README.md) holds the
language-neutral vectors. Every package runs all of them with a small harness,
implements every feature, and fails its run if any case is skipped. A behavior
without a vector is unfinished. These checks prove the vectors today:

- `python/resource/tests/test_conformance.py` runs all of them against the
  Python package (546 run, none skipped; a skip fails the run).
- `typescript/resource/test/conformance.test.ts` runs all of them against the
  TypeScript package on Node.js and Bun (546 run, none skipped; a skip fails
  the run). Streamed uploads buffer a bounded
  body or authorize with a digest the service already trusts; see the
  [package README](../typescript/resource/README.md#streaming-bodies-without-decoding-the-attestation).
- `rust/nebartva-resource/tests/conformance.rs` runs them against the Rust
  crate (546 run, none skipped; a skip fails the run). Body-digest cases run
  through both `DigestVerifier` and the axum `VerifiedBody`. Built without
  the `reqwest` feature it has no HTTPS transport, so only its three
  `authority_transport` cases are skipped in that build.
- `go/nebartvaresource/conformance_test.go` runs them against the Go module
  (546 run, none skipped; a skip fails the run).
- `contracts/resource_conformance_test.go` checks them against the authority's
  own wire types: expected request bodies decode strictly into the authority's
  request types and their bindings pass its validation, accepted answers are
  shapes the authority can produce, the `session_id_not_permitted` and
  `service_identity_http_only` answers are the authority's own refusal
  shapes, and the duration vectors agree with its duration parser.

## Migrating from a vendored helper

Services that carried their own copy of the old single-file
`python/nebartva_resource.py` replace it with the package, moving extensions
onto the documented extension points; services that decode attestations move
to `include_principal` first. The
[package README](../python/resource/README.md#migrating-from-the-vendored-helper)
maps the old names to the new API.
