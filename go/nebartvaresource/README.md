# nebartvaresource

The Go resource package for Nebartva: it authorizes each agent request online
against the authority and answers the authority's grant callbacks. It
implements the resource service package behavior and passes
every shared [conformance vector](../../conformance/resource/README.md).

- Module: `github.com/carlos-sarmiento/nebartva/go/nebartvaresource`, a nested
  module with its own `go.mod`.
- Standard library only. It never imports the authority's `internal/`
  packages, so a consumer's module graph gains nothing but this module.
- Go 1.25 or later. Every Go consumer uses `net/http`; the adapters are
  `net/http` middleware and handlers.
- Versions are tags `go/nebartvaresource/v1.Y.0` at the version shared by
  the four resource packages ([`RESOURCE_VERSION`](../../RESOURCE_VERSION)),
  which behave identically. The version is a release counter, not semver: any
  release may change behavior or the API, so require the exact tag. The counter stays on major version 1, so the module path
  never gains a `/vN` suffix. `v0.1.x` read the body digest out of an
  unverified attestation and is retracted in `go.mod`.

## Use

```go
type Config struct {
	Nebartva nebartvaresource.Config `yaml:"nebartva"` // `nebartva` block
}

authorizer := nebartvaresource.NewAuthorizer(&cfg.Nebartva)

policy, err := nebartvaresource.StandingAccessPolicy(cfg.Nebartva.ServiceID, "", "Use the example service.")
if err != nil {
	return err
}
mux := http.NewServeMux()
nebartvaresource.RegisterCallbacks(mux, &cfg.Nebartva, policy,
	nil) // no grant state: revocations are acknowledged
mux.Handle("/mcp", nebartvaresource.Middleware(authorizer, nebartvaresource.MiddlewareOptions{
	Render: nebartvaresource.JSONRPCRenderer,
})(mcpHandler))
```

`Config` decodes from YAML (yaml.v3 or v2) and JSON with every validation rule,
including `service_token_file` and `validation_token_file`. Handlers read the
verified identity with `nebartvaresource.VerifiedFrom(r.Context())`; identity
comes only from the authority's verified principal. A handler mounted under a
prefix (its mux serves `/ops/mcp` while its own routes read as `/mcp`) sets
`MiddlewareOptions.MountPrefix: "/ops"`, so MCP-ness and discovery classify on
the routed path while the attestation still binds the received target. Behind
`http.StripPrefix` there is nothing to set.

## API summary

| Spec item                                      | Go                                                                                                                                                                             |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `load_config`, schema type                     | `LoadConfig(map, ...LoadOption)`, `Config` (YAML/JSON), `WithTokenFileReader`                                                                                                  |
| `parse_duration`                               | `ParseDuration(string) (time.Duration, error)`                                                                                                                                 |
| `RequestFacts`, `observe`, `routing_path`      | `RequestFacts`, `FactsFromRequest(r, body)`, `Observe(facts)`, `RoutingPath(path, prefix)`                                                                                     |
| `is_discovery`, `DiscoveryOptions`             | `IsDiscovery(method, path, body, opts)`, `DiscoveryOptions{Paths, ExtraMethods, GetIsDiscovery}`                                                                               |
| `Authorizer(config, transport?)`               | `NewAuthorizer(cfg, WithTransport(rt), WithClock(now))`                                                                                                                        |
| `verify`, `authorize`, `authenticate`          | `Verify`, `Authorize`, `Authenticate` (ctx first, `Option` functions)                                                                                                          |
| Per-call options                               | `WithCapability`, `WithPolicy`, `WithDiscoveryMode`, `WithDiscoveryOptions`, `WithRequestChannel`, `WithCoverage`, `WithSessionID`, `WithPrincipalOnDenial`, `WithAttestation` |
| `Capability`                                   | `Capability{Type, Payload, AllowTargetSubset, AllowFieldSubset}`, `DefaultCapability`                                                                                          |
| `DecisionPolicy`                               | `DecisionPolicy{RequireSessionScope, MaxRemainingTTL, RefuseStanding}`                                                                                                         |
| `Verified`, `Authorization`, `Authentication`  | `Verified{Kind, Principal, Authorization, Authentication}`                                                                                                                     |
| `grant_status`                                 | `Authorizer.GrantStatus(ctx, id)`, `ErrGrantNotFound`                                                                                                                          |
| `ResourceError`                                | `*Error{Status, Category, Reason, ServiceID, Capability}`, `AsError`, `NewError`                                                                                               |
| Streamed-body verifier                         | `NewDigestReader(r, digest)` (`body_digest_mismatch`, 400), `BodyDigest`                                                                                                       |
| Middleware, resolver, renderer                 | `Middleware(a, MiddlewareOptions{...})`, `Resolver`, `Route`, `JSONRPCRenderer`, `NewJSONRPCRenderer`, `WriteError`                                                            |
| `check_callback`                               | `CheckCallback(cfg, header)`                                                                                                                                                   |
| `validation_handler`, answer builder           | `ValidationHandler(cfg, policy)`, `BuildValidationResponse(requested, result)`                                                                                                 |
| `standing_access_policy`, `grant_table_policy` | `StandingAccessPolicy(service, title, summary) (ValidationPolicy, error)`, `GrantTablePolicy(map[string]GrantPolicy) (ValidationPolicy, error)`                                |
| `revocation_handler`                           | `RevocationHandler(cfg, hook)`, `ParseRevocation`, `RegisterCallbacks`                                                                                                         |

`WithSessionID` (or `Route.SessionID`) adds the raw session ID to
`Principal.SessionID`, the inbound session for a relayed attestation, on
authorization and authentication alike. The authority honours it only for a
service whose registration sets `expose_session_id`; otherwise the call fails
with 500 `session_id_not_permitted`. A verified service identity is refused
even there, with 403 `service_identity_http_only`: its session ID is
synthetic and never disclosed, and a service identity calls the service's
HTTP API. Without it `SessionID` is empty, and a principal that carries
one anyway is refused.

`WithPrincipalOnDenial` (or `Route.PrincipalOnDenial`) returns the verified
principal of a denial as `Error.Principal`, for a relay whose registration
permits it (else 500 `principal_on_denial_not_permitted`). `ca_file` in the
configuration block sets `Config.CAFile` and `Config.CAPEM`; `NewAuthorizer`
then clones the default transport with the pinned Mozilla roots
(`TrustRootsPEM()` at `TrustRootsVersion`, embedded; the system roots are not
used) plus that bundle
(`CheckCAPEM` validates it). `GrantPolicy.MinTTLSeconds` refuses shorter
finite requests with `ttl_out_of_range`.

`WithAttestation` checks an explicit attestation instead of the header,
`WithRejectOtherCredentials` (or `MiddlewareOptions.RejectOtherCredentials`)
refuses `Authorization`, `Cookie`, or `Agent-Session` alongside the
attestation, and the authorizer option `WithDefaultCapability` replaces
`<service_id>.access` for calls that name no capability, without disabling
discovery. A decision-policy refusal is 403 with `Reason`
`session_scope_required`, `remaining_ttl_exceeded`, or `standing_refused`;
standing means a null expiry. `NewJSONRPCRenderer(JSONRPCRendererOptions{Code,
HTTPStatus})` sets the JSON-RPC code and an HTTP status override;
`JSONRPCRenderer` uses the defaults, and a notification gets `WriteError`.

`GrantPolicy` rows: a nil `Scopes` accepts both scopes and an empty non-nil
list is refused; `Standing` is a `StandingRule`; a zero `MaxTTLSeconds` means
no finite grants; `Canonicalize` returns the canonical payload, a
`*Rejection`, or an error (503); a nil payload is `capability_invalid`.
`GrantTablePolicy` and `StandingAccessPolicy` return an error for an invalid
row, preset, table, service ID, or summary.

A replayed attestation (the authority repeating its recorded answer) is 401
`replay_detected` (`CategoryReplayDetected`), never 503.

A service identity (`service.<service_id>`) on an MCP path (the discovery
paths, default `/mcp` and `/mcp/`) is 403 `service_identity_http_only`
(`CategoryServiceIdentityHTTPOnly`): MCP is for agents. `IsServiceIdentityID`
tells the two apart.

`Verify` holds no per-request state and makes no retries; the transport
follows no redirects, verifies TLS, and enforces the timeout as a total
deadline. A route-selected capability is always authorized, never treated as
discovery. Programming errors (an invalid capability or a body supplied
together with a precomputed digest) are plain errors; the middleware answers
them with 500.

### Extension points

- Per-request and per-tool capabilities: a `Resolver` receives the parsed
  JSON-RPC call (`RPCCall.ToolCall()`), so tool arguments need no second
  parse. Return an `*Error` from the resolver to deny with its status.
- Streaming bodies (for example file uploads): call `Verify` with
  `RequestFacts{BodySHA256: digest}` using a digest the service already
  trusts, and read the body through `NewDigestReader`. It withholds the final
  chunk until the digest matches, so on `body_digest_mismatch` (400,
  `errors.Is(err, ErrDigestMismatch)`) the consumer never sees the end of the
  body; abort before any effect. The package never reads a digest, or
  anything else, out of the attestation; without a trusted digest, buffer the
  bounded body (the middleware does this).
- Several grants on one request: call `Authorize` once per
  attestation with `WithAttestation` and `WithCapability`.
- Validation that consults live state (Axle ports, Ilekun directory): a
  `ValidationPolicy` is an ordinary function with a context; an error answers
  503. `GrantPolicy.Canonicalize` does the same inside a grant table.
- Denial hints: a 403 `*Error` carries the authority reason and the exact
  capability; `ErrorBody` and `JSONRPCRenderer` render them.

### Standing validator rejection codes

`StandingAccessPolicy` returns `capability_invalid` for another type or
payload, `scope_unsupported` for a session-scope request, and
`request_invalid` for a finite agent-scope request (no code means "standing
only"). `ValidationHandler` answers a body that is not a strict validation
request with `request_invalid` before any policy runs.

## Conformance

```sh
go -C go/nebartvaresource test -race ./...
```

The runner reads the vectors in place from `../../conformance/resource`, so
they cannot drift. It runs every case (546 today) and skips none, because the
package declares every optional feature. `make resource-go` also checks that
the module has no third-party requirements.

## Releasing

The module is released with the other resource packages at the shared
`RESOURCE_VERSION`, as the annotated tag `go/nebartvaresource/v<version>`.
Tags never move; a fix is a new shared version.

## Consuming

Require the exact release:

```sh
go get github.com/carlos-sarmiento/nebartva/go/nebartvaresource@v1.6.0
```

## License

LGPL-3.0-or-later; see [LICENSE](LICENSE) and [COPYING](COPYING).
