# Nebartva

Nebartva is a human approval and grant authority for AI agents. An agent that
wants to use a protected service, such as a mail, file, or deployment API,
does not hold that service's credentials or permissions. It sends a signed
request; the service asks Nebartva whether a person has approved this exact
capability for this agent, and Nebartva answers from durable, revocable
grants. When no grant covers the request, Nebartva asks a human once and
remembers the answer for the scope and duration they chose.

Nebartva only decides. Resource services keep their own credentials, policy,
and execution, and a request must pass both the service's local policy and an
online Nebartva allow. Every agent request is bound to its signer, its
session, its destination, and its exact bytes, so an approval cannot be
replayed elsewhere. Client libraries for Python, TypeScript, Rust, and Go
implement the service side identically.

```mermaid
sequenceDiagram
    participant Agent
    participant Service as Resource service
    participant Nebartva
    participant Human as Human approver
    Agent->>Service: Signed request (Nebartva-Request)
    Service->>Nebartva: Is this exact request authorized?
    alt No grant yet
        Nebartva-->>Service: Denied
        Agent->>Nebartva: Request a grant
        Nebartva->>Service: Validate the capability
        Nebartva->>Human: Approve or deny?
        Human-->>Nebartva: Approve (session, agent, or standing)
        Agent->>Service: Retry with a fresh signed request
        Service->>Nebartva: Is this exact request authorized?
    end
    Nebartva-->>Service: Allowed, with the verified principal
    Service-->>Agent: Result
```

## Try it

Follow [`examples/quickstart/README.md`](examples/quickstart/README.md) to run
Nebartva locally and take one agent request through approval.

## Documentation

- [Resource service packages](docs/resource-sdk.md): the per-language SDK
  contract every resource service uses.
- [Request attestation](docs/request-attestation.md): how agents sign exact
  requests, relays, and the verified principal.
- [Service identities](docs/service-identities.md): services that call other
  services as themselves.
- [File transfers](docs/file-transfers.md): the MCP file-transfer extension.
- [Streaming HTTP](docs/streaming-http.md): attested uploads with
  `nebartva-http`.
- [Management MCP](docs/management-mcp.md): administering Nebartva through MCP.
- [Approval feed](docs/approval-feed.md): a scoped read-only feed of pending
  approvals for displays.
- [Operator policy](docs/operator-policy.md): the configuration operators
  change from the UI.
- [Releases](docs/releases.md): versions, tags, and building the packages.
- [Security policy](SECURITY.md): reporting vulnerabilities, deployment
  assumptions, and known limitations.

The rest of this README is the reference for the authority itself.

## Status

Nebartva is built for and run in one personal deployment. It works there,
but its APIs, wire formats, and configuration may change without notice
between versions. The package names on PyPI, npm, and crates.io are held by
placeholder packages; real releases are not published there yet. Build the
Python, TypeScript, and Rust packages from source; Go modules are fetched from
GitHub by tag.

## Overview

Nebartva is a centralized human approval and grant authority for agent
capabilities. It verifies OpenClaw agent-session identity, obtains a
service-owned canonical capability description, records one human decision,
and answers online authorization checks against durable grants.

Nebartva is deliberately a decision service. Resource services keep their
credentials, semantic policy, protected operations, and execution. A signed
agent identity proves who is asking; it grants no capability by itself.

The first integration is a credential-free read-only Canary MCP. Real services are added only after Canary proves the enforced path.

## Components

The repository builds five binaries from one Go module and ships one shell
entrypoint:

- `nebartva` runs the authority HTTP/MCP service, SQLite control store,
  service-validation client, Ikat adapter, operator API, and embedded UI.
- `nebartva-mcp-proxy` exposes a stdio MCP, rereads the current OpenClaw
  identity file for every upstream request, and injects transport identity
  outside model-authored arguments.
- `nebartva-canary` is a read-only resource service whose protected
  `canary_read` tool returns the fixed value `green` after local policy and an
  online Nebartva decision allow it.
- `nebartva-e2e` is a non-secret test resource service whose protected
  `e2e_echo` tool returns only the exact message covered by a fresh online
  authorization. It exercises request validation, approval, grant matching,
  revocation, and request-attestation binding end to end.
- `nebartva-request-signer` listens only on a protected Unix socket, verifies a
  short-lived OpenClaw local-session assertion and peer credentials, and signs
  one exact allowlisted outbound request without exposing its private key.

Reusable clients live in [`client`](client) for Go and
[`rust/nebartva-client`](rust/nebartva-client) for Rust. Both fail closed and
attach the resulting compact JWS only as `Nebartva-Request`.
[`pkg/nebartvamint`](pkg/nebartvamint) is a dependency-free Go package that
mints issuer, signer, and relay tokens in the exact format Nebartva verifies,
with test vectors that Nebartva's own tests verify.

The operator UI is embedded under `/operator/`. It shows pending decisions,
active grants, callback health, agent registrations, and recent online
decisions. An auth gateway in front of Nebartva authenticates the human before requests
reach this route, and Nebartva admits only members of its configured groups;
see [Operator UI authentication](#operator-ui-authentication).

## Trust boundaries

Nebartva owns:

- agent public-key registration and exact ML-DSA-65 compact-JWS verification;
- service registration and bearer authentication;
- live service validation and immutable callback snapshots;
- approval delivery and human decisions;
- finite and standing grant lifecycle;
- online authorization and immediate revocation;
- operator controls and secret-free audit history.

OpenClaw owns the agent private key, stable logical `agent_id` and
`session_id`, token creation and refresh, and the protected per-session token
file. Grant-aware stdio MCP servers opt in with
`mcp.servers.<name>.agentIdentity: true` and receive only
`AGENT_SESSION_TOKEN_FILE` plus narrowly audienced signed assertions.
During migration, identity-aware processes also receive the host-managed
signer-only `NEBARTVA_SESSION_ASSERTION`, authority-only
`NEBARTVA_APPROVAL_ASSERTION`, and fixed
`NEBARTVA_REQUEST_SIGNER_SOCKET`. Neither assertion is a private key. The local
signer and authority accept only their respective audience after verifying the
signature, registered agent, and lifetime.

Each resource service owns capability meaning, canonicalization, display text,
scope and duration choices, local policy, resource credentials, and the
protected operation. Authorization is always:

```text
service local policy AND online Nebartva allow
```

A successful validation response may include optional `additional_data`. The
service uses this bounded JSON value to give the human approver context that the
agent did not and should not provide. Nebartva stores it only in the request's
validation snapshot and displays it while the request is pending. It is never
part of the canonical capability payload, grant, or authorization match.

## Identity contract

The agent token is a compact ML-DSA-65 (FIPS 204) JWS with the fixed
protected header:

```json
{"alg":"ML-DSA-65"}
```

### Key types

Agent, principal-issuer, and request-signer keys are ML-DSA-65. A public key
is the raw 1952-byte key written as unpadded base64url (2603 characters). A
key ID (`kid`) is `sha256:` and the unpadded base64url SHA-256 of that raw
key. Signatures are pure ML-DSA-65 with an empty context (3309 bytes), and
every token's header `alg` is `ML-DSA-65`. Signer private keys are PKCS #8
`PRIVATE KEY` PEM files. `nebartva-agent keygen` writes one.

Nebartva picks the verifier from the registered key's type, and the header
`alg` must name that same type, so a token never verifies under another
algorithm's key.

**Deprecated:** Ed25519 keys (32 bytes, 43 characters, `alg` `EdDSA`, and the
fixed legacy header `{"alg":"EdDSA"}`) are still verified so that existing
runtimes keep working. Ed25519 is accepted only until existing runtimes migrate; it will be removed. Do not register new
Ed25519 keys. All Ed25519 code is in `internal/signingkey/legacy_ed25519.go`.

Its payload contains exactly `agent_id`, `session_id`, and integer `iat`. The
authority rejects extra claims, malformed or noncanonical tokens, unacceptable
future skew, disabled registrations, and tokens older than one hour. It stores
only a keyed session fingerprint; raw tokens and raw session IDs never enter
SQLite, logs, channel messages, operator views, or model context. The one
exception is an opt-in answer to a service: a service whose registration sets
`expose_session_id` may ask for the raw session ID in its verified principal
(the raw session ID is never otherwise disclosed).

### Principal issuers

A principal issuer lets one key set sign for many principals that hold no
Nebartva key of their own, such as the bearer-token clients of the Ilekun MCP
gateway. The optional top-level `principal_issuers` list registers each
issuer:

```yaml
principal_issuers:
  - id: ilekun
    enabled: true
    public_keys:
      - <base64url ML-DSA-65 public key>
    agent_id_prefix: "ilekun."
    runtime_id: ilekun
```

`agent_id_prefix` is an identifier followed by one trailing dot. Prefixes may
not overlap, and no configured or dashboard-registered agent ID may start with
one. An issuer principal's agent ID is the prefix followed by 1 to 64
characters of `[a-z0-9-]`, for example `ilekun.dev-laptop`.

Wherever Nebartva verifies a local-session assertion (nested in a request
attestation), an approval proof, or a legacy V1 `Agent-Session` token for an
agent ID under an issuer prefix, it uses that issuer's keys and never the
agent registry. Local and approval assertions must carry the issuer's
`runtime_id`. The `kid` rule is unchanged, and legacy tokens try every issuer
key. A disabled issuer fails every proof it signed, and an issuer-shaped agent
ID that no issuer claims is rejected.

An issuer principal is otherwise a full principal: grants, session
fingerprints, authorization history, and operator views key on its full
`agent_id`. Its first grant request records a keyless agent row that anchors
its requests and grants. The identity tab lists issuers read-only, and lists
issuer principals that have a row with an enable switch: disabling one makes
every proof its issuer signs for it fail, without affecting the issuer's other
principals. Request signers that sign for issuer principals list
the issuer's runtime in `allowed_runtimes` and leave `allowed_agents` empty.

The stdio proxy reopens `AGENT_SESSION_TOKEN_FILE` for every HTTP request. It
does not cache token contents for process lifetime. Identity and ordinary MCP
authentication are separate headers and separate credentials.

The proxy requires an explicit identity mode. `--identity-mode legacy-v1`
retains the rotating V1 file contract. `--identity-mode request-attestation`
requires `--service-id`, binds the complete final MCP request bytes through
the local signer, and never falls back to V1.

Every proxy invocation also declares `--upstream-kind authority` or
`--upstream-kind resource`. The authority kind forwards only the distinct
authority-audience approval proof needed by grant-management endpoints and
requires `legacy-v1` while those endpoints also use the rotating agent token.
The resource kind keeps the signer-audience assertion inside the local signer
boundary and, in request-attestation mode, forwards only the resulting request
attestation. Unknown or incompatible combinations fail startup.

OpenClaw generates one rotating `AGENT_SESSION_TOKEN_FILE` for the current
agent session and injects the same path into every identity-bearing stdio MCP
process. The proxy rereads that shared file for every request.

Each stdio MCP declaration passes its HTTP destination when it starts the
proxy:

```text
nebartva-mcp-proxy https://nebartva.example.test/mcp --upstream-kind authority --identity-mode legacy-v1
nebartva-mcp-proxy https://viewer.example.test/mcp --upstream-kind resource --identity-mode request-attestation --service-id viewer
```

The two assertions also come as files. `NEBARTVA_SESSION_ASSERTION_FILE` and
`NEBARTVA_APPROVAL_ASSERTION_FILE` name protected files (mode 0600 or
stricter, at most 16 KiB) that the proxy rereads for every request, like the
token file. An assertion lives at most ten minutes, while the proxy runs for
the whole session. A proxy that sets both a variable and its `_FILE`
variant fails at startup, as does a file that cannot be read.

An invocation may also pass `--ordinary-auth-token-file` when the HTTP MCP
requires a separate bearer credential. Timeout and response-size bounds have
defaults of 60 seconds and 256 MiB. Timeouts and response limits can be adjusted
within enforced bounds with `--timeout-seconds` and
`--maximum-response-bytes`. Invocation arguments do not create, copy, or select
session-token files. Stdio JSON requests are limited to 64 MiB. HTTP responses
are buffered and validated before the proxy forwards them, so deployments must
budget memory for the size of responses they actually receive. The request and
response limits are ceilings, not up-front reservations: request scanning starts
at 64 KiB and response storage grows only as bytes arrive. A known oversized
HTTP `Content-Length` is rejected before its body is read.

### Agents without a runtime: nebartva-agent

`nebartva-agent` gives any MCP client an agent identity when no agent
runtime mints one. It uses ML-DSA-65 only and refuses Ed25519 keys.

```text
nebartva-agent keygen -out agent-key.pem
nebartva-agent pubkey -key agent-key.pem
nebartva-agent session -key agent-key.pem -agent ID -runtime ID -dir DIR \
    [-session ID] [-channel operator|webhook:ID] [-refresh 4m] [-once]
```

- `keygen` creates a new ML-DSA-65 private key (PKCS #8 PEM, mode 0600; it
  never overwrites a file) and prints the public key to register.
- `pubkey` prints the public key of an existing key file.
- `session` writes `session-token`, `session-assertion`, and
  `approval-assertion` into `DIR` (mode 0600, each replaced atomically),
  prints the three variables that point the proxy at them, and rewrites them
  every `-refresh` until stopped. The assertions last ten minutes and the
  session token one hour, so one missed refresh is not fatal. The session ID
  is random unless `-session` sets it, and the approval channel defaults to
  the operator UI. `-once` writes the files and exits.

The `-runtime` ID must be one the request signer lists, with the agent's uid
in that runtime's `allowed_uids`. The
[quick start](examples/quickstart/README.md) runs this end to end.

## Capability and grant model

One request represents one capability and creates at most one grant. A
capability is the authenticated service plus an exact canonical `type` and
JSON `payload` pair returned by the service's validation callback.

Scope is explicit:

- `session` binds the grant to the exact verified logical session.
- `agent` binds the grant to the verified agent across sessions.

Finite access requires a positive `ttl_seconds`. Standing access requires
explicit `standing: true`, is available only at agent scope, and omits TTL.
Omission, null, zero, or malformed duration never creates standing access.
V1 finite grants are bounded to one year before seconds are converted to a Go
duration.

A request may also carry an optional `request_expires_at` RFC3339 instant that
bounds how long the pending request stays open. It may only shorten the
configured pending window, never extend it: the effective deadline is the
earlier of the configured lifetime and the requested instant. The pending window
is stored with conservative second precision: the requested instant is first
required to be strictly in the future, then floored to a whole second, then
clamped to the configured lifetime, then re-checked to remain strictly in the
future; if any step leaves it no longer in the future the request is rejected as
`request_deadline_invalid`. A malformed or already-elapsed instant is rejected the
same way, including when the instant lapses between validation and creation. A
retry reuses the still pending request and never extends its deadline; an
already-expired request can only be reopened as a fresh request with its own
approval. Grant TTL and standing semantics are unaffected.

### Authorization checks

Services ask about a session. A check names the authenticated service, the
verified agent and session, and an exact canonical `type` and `payload`.
Nebartva decides whether a grant covers that session. Checks are read-only and
never consume a grant.

The optional `scope` field of a check selects how it is matched:

| Check `scope`        | Grants considered, in order                                                                                    | Override lease |
| -------------------- | -------------------------------------------------------------------------------------------------------------- | -------------- |
| omitted or `session` | A session grant for the verified session, then an opted-in `password.read` field subset, then any agent grant. | Yes            |
| `agent` (deprecated) | Agent grants only, reported exactly as stored.                                                                 | No             |

A check may set `"allow_target_subset": true` when its payload is a JSON
object. A grant whose payload lists several targets then also covers a check
naming some of them: both payloads have exactly the same keys, every member
that is not a non-empty array in the check is equal, and every element of a
non-empty array in the check equals (canonically) some element of the grant's
array under the same key. For example, a grant for `{"servers":["docs","inventory"]}`
covers a check for `{"servers":["inventory"]}` but not one for
`{"servers":["weather"]}`, and an empty list in the check matches only an empty
list. Only top-level arrays are lists of targets; a nested array must be
equal. Service, agent, type, scope, session, expiry and revocation rules are
those of exact matching. Exact matching always comes first: a target-subset
match is tried only after every match in the table above failed, in the
same scope order, and among several covering grants the one exact matching
would prefer wins (standing, then the latest expiry). Without the flag, or on
legacy `/v1/authorize` checks, payloads match exactly. It can't be combined
with `allow_field_subset`.

With `allow_field_subset`, a session `password.read` grant that names
several fields covers a check for some of them. Each payload selects fields
with exactly one of `field` (one name) or `fields` (a non-empty list of
distinct names). The names are opaque to Nebartva: the service defines them
and validates them when the grant is requested. Every requested name must be
in the grant, and all other members of the two payloads must be the same and
equal. For example, a grant for
`{"fields":["notes","password"],"item_id":"one"}` covers a check for
`{"field":"notes","item_id":"one"}` but not one for another item or for
`{"field":"username","item_id":"one"}`.

Agent grants that cover a session may be standing or unexpired finite grants.
`allow_agent_fallback` is still accepted, but it no longer changes anything:
session checks always fall back to agent grants. Explicit `agent` checks keep
their original semantics so services that have not migrated keep working. Each
one is recorded in the authorization history with scope `agent`, and allows
carry the reason `agent_scope_deprecated` there. The response reason stays
empty. Setting `authorization.reject_agent_scope_checks: true` denies every
explicit `agent` check with reason `agent_scope_rejected`. It defaults to
`false`; enable it only after every service asks by session. A
request-attested rejection happens before the replay claim, so it does not
consume the attestation.

Answers keep the original V1 field set. `scope` is the scope of the grant that
matched, so `agent` means the agent's grant covers the session. A `null`
`expires_at` means standing access. A deny reports the scope that was checked.

A request may opt into more detail with `"response_detail": "coverage"`. The
answer then also carries `standing` and `overridden`, plus `covered_by`
(`session` or `agent`) on an allow. These fields are never sent without the
opt-in because deployed services decode answers strictly. Authorities without
this support reject the unknown request field, so send it only after the
authority is upgraded. Any other `response_detail` value is rejected.

### Operator standing override

The operator console can approve any pending request as an agent-scoped
standing grant, even when the service did not offer that option. The grant
records what it overrode in `grants.override_of`: `standing` or `finite`.

When the overridden request asked for time-limited access, session checks
report the grant as the lease the requester asked for. The answer has `scope`
`session` and an `expires_at` 24 hours after the moment of the check. With the
coverage opt-in it also has `covered_by: "session"`, `standing: false`, and
`overridden: true`. Every check moves the expiry forward, so the lease lasts
exactly as long as the grant, until revocation or approved release.
`GET /v1/grants/{grant_id}` reports the same rolling expiry with `active: true`.
After revocation it reports the revocation instant as `expires_at`. Explicit
`agent` checks still see the stored agent-scoped standing grant.

An override of a request that already asked for standing access is reported
as standing agent coverage, with `overridden: true` under the opt-in. The
operator console marks every overridden grant.

## HTTP and MCP surfaces

The public listener serves:

- `GET /healthz`
- `GET /.well-known/openapi.json` (this listener's OpenAPI document, public)
- `POST /mcp`
- `POST /mcp/manage` (separate management tools and grants)
- `/operator/` and `/operator/api/*`

The service listener serves:

- `GET /healthz`
- `POST /v1/authorize`
- `POST /v1/request-authorize`
- `POST /v1/grant-requests`
- `GET /v1/grant-requests/{request_id}`
- `GET /v1/grants/{grant_id}`
- `POST /v1/grants/{grant_id}/release`
- `GET /v1/agents` (registered agent IDs, for a service granted `list_agents`)

`/healthz`, `/.well-known/openapi.json`, `/mcp`, and `/mcp/manage` read no
browser identity. Only `/operator/` and `/operator/api/*` do, as
[Operator UI authentication](#operator-ui-authentication) describes. The
service listener has no browser surface.

Neither MCP endpoint reads the request Host, so an alias, an internal name, or
an unexpected port on `Host` always reaches the MCP application. Both check
`Origin` instead. A request with no `Origin` header is an ordinary non-browser
MCP client and falls through to MCP authentication unchanged. A request that
does carry one must carry exactly one `Origin` header equal to
`server.public_origin` (without its optional trailing slash) byte for byte,
or it is refused with
`403 origin_not_allowed` before the MCP application runs: duplicate `Origin`
headers, a trailing slash, `null`, and every other value are refused, with no
normalisation of the value. That check is what stops a page on another site
from driving a credentialed MCP request. Startup applies the same rule to the
configuration: `server.public_origin` must be written exactly as a browser
sends `Origin` under the WHATWG URL rules (lowercase host, no `:443`, no port
leading zeros, dotted-decimal IPv4, compressed hex IPv6 including
IPv4-mapped addresses, and a DNS name's trailing dot kept as a distinct
origin), optionally followed by one `/`. Any other spelling of the same
origin is refused at startup with the spelling to use, so a configuration
that starts always admits its own browser. A domain with non-ASCII
characters must be written in its Punycode (A-label) form, because that is
what the browser sends: for `nébartva.example.test` configure
`https://xn--nbartva-bya.example.test`. Nebartva does not convert Unicode
names itself and refuses them at startup.

No listener here rewrites the client
address from `X-Forwarded-For` or `Forwarded`, so the peer Nebartva compares
against `browser.trusted_proxy_ips` is always the real socket peer.

The bare `POST /mcp` and `POST /mcp/manage` paths are served directly by their
handlers and are never redirected: an attestation binds the method and path, so
a redirect would force the client to sign a second one. The only redirect on
this listener is `GET /` to `/operator/`, which sends a relative `Location`; no
response on this listener builds a URL from the request Host.

`GET /v1/agents` answers `{"agents":[{"id":...,"enabled":...}]}` for a service
that presents its own service token and whose registration sets `list_agents`:
every registered agent in ID order, a disabled agent included with `enabled`
false, and never a principal issuer's dotted agent IDs, which are not
registrations. A missing or unknown token gets 401 `service_token_invalid` and
a service without the permission gets 403 `agent_list_not_permitted`, so a
service that may read grants still cannot enumerate agents. The answer is
always `Cache-Control: no-store`: Ilekun reads it as its only source of agent
IDs, so an agent the operator disables or removes is gone on the next read.

### Operator UI authentication

The operator UI is the grant-approval inbox. It sits behind an auth gateway
whose browser route admits only OIDC humans, so the gateway never forwards an
agent's identity to the approval surface.
`/mcp`, exact `GET`/`HEAD` `/healthz`, and the two exact Nebartva callback paths
keep their own routes. Nebartva has no users of its own, so it trusts the
gateway's identity headers as follows:

- It trusts `X-Auth-*` only when the TCP peer is exactly one of
  `browser.trusted_proxy_ips`. That exact proxy peer is the whole trust
  boundary: Nebartva is reachable only through the reverse proxy, so the
  request Host is never checked and never causes a rejection. Aliases,
  internal names, and ports on the Host are therefore all accepted.
  `X-Forwarded-For` and similar headers never identify the proxy.
- The request must carry exactly one `X-Auth-Kind: human`, one
  `X-Auth-Issuer` equal to `browser.issuer`, one `X-Auth-Subject`, and one
  `X-Auth-Session`, and no `Authorization`, `Agent-Session`, or
  `Nebartva-Request`. Anything else is `401 authentication_required`.
- `X-Auth-Groups` must appear exactly once and be well formed. A missing,
  repeated, or malformed header is also 401. A well-formed list that contains
  none of `browser.allowed_groups` (exact, case-sensitive) is
  `403 group_not_allowed`. An empty allowed list admits nobody, so startup
  refuses it.
- `X-Auth-Name` is strictly percent-decoded display text. It is never used to
  authorize, key, or deduplicate.
- The retired `X-Forwarded-User` header is never read. The old `operator`
  block, `identity_header`, `trusted_proxy_networks`, `trusted_hosts`, and
  `allowed_subjects` fail startup.

Writes use `POST` and must be exact same-origin. They need one `Origin` equal
to `https://<browser.host>`, and no `Sec-Fetch-Site` other than
`same-origin`. They also need one `X-Nebartva-CSRF` token. `GET
/operator/api/snapshot` returns a token bound to that origin, the issuer, the
subject, and the gateway's `X-Auth-Session`. The token is an HMAC, valid for
one hour, keyed by a random per-process secret. No cookie or server state is
needed. A token from another login session, another human, or a previous
process fails with `403 csrf_invalid`. The UI fetches a fresh token before
each write and never retries one automatically. Every response has
`Cache-Control: no-store`.

#### Approver attribution

Every operator action is recorded under the stable principal
`human:<subject>`. Nebartva trusts exactly one issuer, so the issuer is not
part of the principal. This covers approvals and denials (`requests.decided_by`
and `grant_release_requests.decided_by`), grant approvers (`grants.approver`),
revocations (`grants.revoked_by`), state changes, registrations, deletions,
and their `audit_events.actor_id`. Human audit rows also record the decoded
name as `metadata.actor_name`. Ikat settlement messages show
`Name (human:<subject>)`. The console shows the name, or `User <first 8
characters of the subject>` when there is none, with the principal under its
technical details.

The change is forward-only and needs no data migration. Rows written before
it keep the operator's email address in the same columns. No authorization
decision reads a stored approver. Request history only shows the current
operator's name beside their own `human:` rows, so both forms stay readable.
`read_audit_log` `actor` filters match whichever form a row holds. Ikat
decisions keep the Ikat user ID as before.

Service routes require the service's opaque bearer credential. Legacy
`/v1/authorize` additionally requires the signed agent identity in
`Agent-Session`. Service-originated `/v1/grant-requests` requires the signed
authority approval proof in `Agent-Approval-Assertion`. Its verified
`approval_channel` claim is the only approval destination; request bodies
cannot supply or override the channel or the bearer-authenticated service.

The request-status endpoint requires the service bearer credential and a fresh
signed `Agent-Session` identity for the original requesting agent and session.
It returns only `request_id`, `state`, and `request_expires_at`, with
`Cache-Control: no-store`. States are `pending`, `approved`, `denied`, `expired`,
and `cancelled`. Unknown requests and requests owned by another service, agent,
or session all return `404 request_not_found`; invalid credentials return 401.
The endpoint is available only on the service listener, not the public listener.

The grant-release endpoint requires both the service bearer credential and the
fresh signed `Agent-Session` identity that owns the grant. The grant must also
belong to the authenticated service. Every early release, including finite
grants, requires human approval through the operator UI. Release requests do
not post notifications to Ikat, including during background retries.
Until approved, the grant remains active until its normal expiry or revocation.
Release requests return `released: false`, `pending: true`, and a request ID;
repeated pending requests return the same ID. Successful releases are idempotent;
cross-service, cross-agent, cross-session, and unknown grant IDs return
`404 grant_not_found`. The endpoint is not exposed on the public listener.

The grant-status endpoint lets a resource service re-check a grant it is
already enforcing, for example before extending a lease, without an agent
session. It requires only the service bearer credential and returns
`Cache-Control: no-store` with exactly:

```json
{"grant_id": "…", "active": true, "expires_at": 1787883600, "revoked_at": null}
```

`expires_at` and `revoked_at` are unix seconds or `null`; a `null`
`expires_at` is a standing grant. An operator override of a time-limited
request reports a rolling lease instead; see
[Operator standing override](#operator-standing-override). The field set never
changes. `active` is true only when the grant is not revoked and has not
reached `expires_at`. Grants owned by another service,
unknown IDs, and empty or longer-than-128-byte IDs all return
`404 grant_not_found`; invalid or disabled service credentials return
`401 service_token_invalid`; storage failures return
`503 authority_unavailable`. Error bodies use the shared
`{"error": {"code": "…"}}` shape. The route is only on the service listener.

### Service callbacks

Every service registration stores one `callback_origin`: `https://`, a
lowercase host, and an optional non-default port, with no path, query,
fragment, or credentials (for example `https://viewer.example.test`). Nebartva
derives both callbacks from it, so a service cannot choose its own callback
URLs:

| Callback   | Request                                                    |
| ---------- | ---------------------------------------------------------- |
| Validation | `POST {callback_origin}/.well-known/nebartva/validate`     |
| Revocation | `POST {callback_origin}/.well-known/nebartva/revocations`  |

Both carry `Authorization: Bearer <the service's validation callback
credential>`. Redirects are never followed. Two registrations may share an
origin; the service tells them apart by which callback credential arrives.
Every service must answer both paths. A service that keeps no grant state
authenticates the revocation push and returns any 2xx. The operator editor,
the snapshot, and the management `get_service` and `list_services` tools show
the derived `validation_url` and `revocation_url` read-only beside
`callback_origin`.

### Revocation push

Nebartva POSTs every revocation of a grant a service owns to that service's
derived revocation callback:

```http
POST {callback_origin}/.well-known/nebartva/revocations
Authorization: Bearer <the service's validation callback credential>
Content-Type: application/json

{"grant_id": "…", "revoked_at": 1787881200, "reason": "release_approved"}
```

`revoked_at` is unix seconds. `reason` is the stored revocation reason:
operator-entered text for dashboard revocations, `release_approved` for
a human-approved release of a finite grant, and
`standing_release_approved` for an approved standing-grant release. The
receiver should authenticate the bearer credential, treat the push as
idempotent by `grant_id`, and answer any 2xx once it has recorded the
revocation. Redirects are not followed and every non-2xx status or transport
error counts as a failed attempt. Grant expiry is not a revocation and is never
pushed; services read `expires_at` from authorization or grant status instead.

Every revocation path (operator revocation and approved grant release by
operator or channel) writes a
`grant_revocation_notifications` outbox row in the same SQLite transaction as
the revocation itself. Delivery is attempted in the background immediately
after the revocation commits, so the revoking caller never waits on the
service. Each service's rows are pushed in order by at most one worker at a
time, and a worker stops at its service's first failed push, so a slow or
unreachable service delays only its own notifications. A pass takes at most
10 rows per service and skips services already being pushed, so one service's
backlog never crowds another out of a batch; skipped rows follow as soon as
that service's worker finishes. Maintenance does not wait for push workers.
Undelivered rows are retried by the one-minute maintenance loop once their last
attempt is at least 30 seconds old, with a 10-second budget per attempt, and
are marked `abandoned` (and audited) after 10 failed attempts. Rows settled as
`skipped` predate schema 11, when services without a revocation URL were never
pushed; they are not replayed. The push is a prompt hint, not the source of
truth: a service that must not miss a revocation still calls
`/v1/request-authorize`, `/v1/authorize`, or `GET /v1/grants/{grant_id}`
before acting on a grant.

Pending requests past their deadline report `expired` immediately, without
waiting for the background sweeper or mutating the database. An `approved`
request describes the human decision, not the current validity of its grant.
Services must still call the authorization endpoint before resource access:
revocation and grant expiry do not rewrite the original approval decision.
No channel, purpose, payload, session fingerprint, or credentials are returned.

`/v1/request-authorize` never accepts a local assertion directly. The
authenticated resource service submits the signed request attestation plus its
independently observed method, path/query, selected headers, body digest,
capability, optional scope, operation metadata, and optional
`response_detail`. Legacy `/v1/authorize` takes the same optional `scope` and
`response_detail` fields; see [Authorization checks](#authorization-checks).

The authority's MCP surface provides `list_services`, `request_grant`,
`grant_status`, and `release_grant`. `request_grant` derives both identity and
approval channel from the verified authority-audience approval proof. The
channel is never a tool argument or unsigned transport field. Assertions
without an approval channel fail closed. A proof may name an Ikat channel or
the operator UI; see [Operator-channel approvals](#operator-channel-approvals).

The MCP endpoint also accepts a request attestation or a relayed attestation
addressed to the reserved service ID `nebartva` in `Nebartva-Request`, which
lets a relay such as Ilekun forward these tools. That header is then the only
identity source: `Agent-Session` and `Agent-Approval-Assertion` are ignored.
`request_grant` takes the approval channel from the optional
`approval_channel` claim of the nested local assertion.

Management tools use the separate `nebartva-manage` audience at `/mcp/manage`.
Service reads, creation, changes, agent registration reads, creation, changes,
audit reads, and grant management each require an independent grant. The
tools are listed by `tools/list` on that endpoint.

## Configuration

Application code reads exactly one strict YAML file. Unknown fields and
multiple YAML documents fail startup. Nebartva reads
`/run/nebartva/config.yaml`. The file is credential-bearing runtime material,
but the authority reads it with ordinary filesystem permissions: it does not
check the file's mode, type, or link count, and it follows symlinks. Whoever
installs the file is responsible for keeping it readable only by the
authority's user.

Configuration contains:

- public and service listener addresses, data directory, and public origin;
- identity age, clock-skew, and session-fingerprint settings;
- request lifetime and limits (one-time import into the operator policy);
- required 90-day authorization-event retention and prune batch size, and the
  services excluded from the authorization log (exclusions are a one-time
  import into the operator policy);
- the operator UI browser profile: `browser.host`, `browser.issuer`,
  `browser.trusted_proxy_ips`, and `browser.allowed_groups` (see
  [Operator UI authentication](#operator-ui-authentication));
- Ikat base URL, bot identity, and bot credential, plus approver user IDs
  (one-time import into the operator policy);
- optional `channels.webhooks` approval notification endpoints (see
  [Webhook approvals](#webhook-approvals));
- legacy agent IDs, enabled state, and ML-DSA-65 (or deprecated Ed25519) public
  keys for one-time import;
- legacy service registrations for one-time database import: IDs, enabled
  state, active service credentials, `callback_origin` (see
  [Service callbacks](#service-callbacks)), and callback credential. The
  former `validation_url` and `revocation_url` keys are rejected.
- request attestation clock skew and the keyed replay fingerprint secret, plus
  request-signer registrations (one-time import into the operator policy);
- the optional `authorization.reject_agent_scope_checks` switch, default
  `false`, which denies deprecated explicit `agent` checks (one-time import
  into the operator policy);
- optional `principal_issuers` (see [Principal issuers](#principal-issuers);
  one-time import into the operator policy);
- legacy `approval_readers` for one-time database import into the scoped
  approval metadata feed.

The operator policy holds request signers, principal issuers, Ikat approvers,
audit exclusions, the agent-scope switch, and request limits. The first start
of a policy-capable image imports them from YAML; from then on the database
owns them and the operator console's **Trust and limits** tab changes them
without a restart.

Durations are strings with one non-negative integer and one unit (`ms`, `s`,
`m`, `h`, or `d`, where `d` is 24 hours), for example `30s` or `90d`. Bare
numbers, fractions, compound values such as `1h30m`, and the former
unit-suffixed keys (`token_max_age_seconds` and the rest) are rejected.

| Key                                     | Accepted values                                      |
| --------------------------------------- | ---------------------------------------------------- |
| `identity.token_max_age`                | exactly `1h`                                         |
| `identity.future_clock_skew`            | whole seconds, `0s` (none) to `5m`                   |
| `request_attestation.future_clock_skew` | whole seconds, `0s` (none) to `60s`                  |
| `requests.lifetime`                     | whole seconds; `0s` or omitted: no pending deadline  |
| `requests.validation_timeout`           | whole seconds, `5s` to `45s`; omitted: `30s`         |
| `audit.authorization_retention`         | exactly `90d`                                        |

The request signer takes `attestation_lifetime` (whole seconds, `30s` to
`60s`) and `future_clock_skew` (whole seconds, `0s` to `60s`). The canary and
end-to-end services take `timeout` (whole seconds, `1s` to `30s`).

The service ID `nebartva` is reserved for the authority's own MCP endpoint. No
service may be registered under it. Signers may attest any service audience;
ordinary services must be registered and enabled to authenticate. A signer
with `allow_relay: true` may forward verified inbound requests addressed to
the registered service with that signer's ID, including to the authority.

Authority signers no longer accept `allowed_services`. Replace the removed
`request_attestation.relays` section with `allow_relay: true` on the matching
signer, retaining any overlapping relay keys in its public key set. The local
signing daemon has no agent-key copies or service, method, and path lists. It
reads current identity keys from Nebartva, authenticated with its existing
signing key.

Executable fixtures under [`contracts/v1`](contracts/v1) document the V1
request, response, callback, Ikat, webhook, OpenClaw, proxy, and Canary
shapes. Their values are synthetic and must never be reused as credentials.

## Container startup

The image runs the selected binary directly. By default, the authority reads
`/run/nebartva/config.yaml`, the request signer reads
`/run/nebartva-request-signer/config.yaml`, Canary reads
`/run/nebartva-canary/config.yaml`, and the E2E service reads
`/run/nebartva-e2e/config.yaml`. Mount a configuration file at the selected
binary's path and keep it readable only by the user the binary runs as. The
request signer, Canary, and the E2E service refuse to start when their file is
a symlink, is not a regular file, has more than one link, or has any group or
other permission bit set. The authority makes none of these checks on its own
file.

Configuration and credential changes activate through an ordinary container
restart. There is no watcher, hot reload, secret materializer, or
application-level rotation protocol.

## Ikat approvals

Before posting an approval, Nebartva checks the requested channel's members.
If access is denied, it adds only its own bot identity through Ikat's membership
API, then checks membership again and requires a configured approver in the
channel. This supports public and private channels; the bot token needs admin
permission for private membership changes. The destination comes only from the
verified approval assertion. Existing membership needs no join request.

Approval cards and separate decision-result messages are authored by Nebartva
without mentioning the requesting agent. Approval request details appear in a
two-column Markdown table. Each card also sends Ikat a one-line
`notification_text` that push notifications show instead of the table, for
example "Agent-a needs approval for Ilekun MCP Gateway: “install the Notes
server”". The agent's unverified purpose is quoted to set it apart from the
verified names; without one, the capability stands unquoted. Release cards send
"Agent-a asks to release its Ilekun grant". The 300-character cap counts
characters (runes), as Ikat's limit does. Delivery follows each agent's ordinary
channel subscription rules.
The original card is updated through the channel-scoped messages endpoint.
Notification failures after a committed decision never report that approval
was rejected; interaction acknowledgements do not emit system notices.

The Ikat adapter owns an authenticated direct-plugin WebSocket for the
configured bot. It maintains hello, heartbeat, reconnect, and component
interaction handling while REST calls publish and settle bot-owned cards.

Every decision independently verifies the bot owner, configured approver,
channel target, message reference, request ID, one-time nonce, component state,
and selected immutable option. Failed notification attempts remain visible in
the web inbox and are retried within the configured request lifetime (24 hours
in the shipped configuration). Settled and expired interactions cannot create
another grant.

## Webhook approvals

A webhook channel tells an outside system that an approval is waiting, for
example a pager, a chat bridge, or a ticket queue. It only notifies: the
approval is decided in the operator console, exactly like an
operator-channel request.

The shared-secret HMAC signature is meant for third-party receivers that
cannot verify Nebartva identities. Do not use it between services that both
trust this Nebartva: a receiver that is itself a Nebartva-protected service
should authenticate the sender by its Nebartva service identity (a
`Nebartva-Request` attestation it verifies on its HTTP API), not by a shared
secret. The webhook adapter does not send such attestations yet, so wiring a
first-party receiver needs that delivery mode added first.

Configure one entry per receiver under `channels.webhooks`:

```yaml
channels:
  webhooks:
    - id: "pager"
      url: "https://hooks.example.test/nebartva"
      signing_secret: "at-least-32-bytes-of-random-secret-material"
      operator_url: "https://nebartva.example.test/operator"
```

| Key              | Accepted values                                                                       |
| ---------------- | ------------------------------------------------------------------------------------- |
| `id`             | Required and unique. 1 to 64 of `a-z`, `0-9`, `-`, `_`; not starting with `-` or `_`. |
| `url`            | Required. An absolute `https` URL without credentials or fragment. Any host.          |
| `signing_secret` | Required. At least 32 bytes. Its bytes are the HMAC key.                              |
| `operator_url`   | Optional. An `https` operator UI base for links, without query or fragment.           |

An omitted `operator_url` defaults to `server.public_origin` followed by
`/operator`. The list is optional and has no other defaults. Unknown keys fail
startup, and configuration errors never echo a URL or secret.

An approval proof names a webhook as `{"adapter":"webhook","target":"<id>"}`.
A grant request naming an ID that is not configured fails with
`approval_channel_required`.

### Delivery

Each notification is one `POST` of a JSON body to `url`, with a 5-second
timeout. Redirects are not followed. Any 2xx response is a delivery; the
response body is ignored. The headers are:

| Header                       | Value                                                    |
| ---------------------------- | -------------------------------------------------------- |
| `Content-Type`               | `application/json`                                       |
| `Nebartva-Webhook-Id`        | The webhook `id`.                                        |
| `Nebartva-Webhook-Event`     | The body's `event`.                                      |
| `Nebartva-Webhook-Timestamp` | Unix seconds when the attempt was signed, in decimal.    |
| `Nebartva-Webhook-Signature` | `v1=` and the lowercase hex HMAC-SHA256 described below. |

The signature is HMAC-SHA256, keyed with the bytes of `signing_secret`, over
the timestamp header value, a period (`.`), and the exact body bytes. A
receiver should recompute it over the raw body before parsing, compare in
constant time, reject timestamps more than a few minutes from its clock, and
treat `event_id` as an idempotency key: a retried delivery carries the same
`event_id` with a new timestamp and signature.

Events:

| Event                | Sent when                                                        |
| -------------------- | ---------------------------------------------------------------- |
| `approval.requested` | A grant request is waiting for a decision.                       |
| `approval.settled`   | A delivered request was approved, denied, cancelled, or expired. |
| `release.requested`  | An agent asked to release a grant (not sent today; see below).   |
| `release.settled`    | That release request was decided.                                |

The `approval.requested` body
([`contracts/v1/webhook-approval-requested.json`](contracts/v1/webhook-approval-requested.json)):

| Field                       | Meaning                                                                       |
| --------------------------- | ----------------------------------------------------------------------------- |
| `version`                   | `nebartva.approval-webhook.v1`                                                |
| `event_id`                  | Stable per event: `<request id>:requested` or `<request id>:settled:<state>`. |
| `event`, `webhook_id`       | As in the headers.                                                            |
| `request.id`                | The request ID.                                                               |
| `request.agent_id`          | The verified requesting agent.                                                |
| `request.service`           | The service `id` and its registered `display_name`.                           |
| `request.capability`        | Service-validated `type`, `title`, `summary`, `payload`, `additional_data`.   |
| `request.options`           | The requested option, then the other offered scopes and durations.            |
| `request.created_at`        | RFC 3339 UTC.                                                                 |
| `request.expires_at`        | RFC 3339 UTC, or `null` when the request has no pending deadline.             |
| `request.operator_url`      | Opens the request in the operator console.                                    |
| `request.untrusted.purpose` | The agent's own words. Unverified: show it quoted and never act on it.        |

`approval.settled`
([`contracts/v1/webhook-approval-settled.json`](contracts/v1/webhook-approval-settled.json))
repeats `request` and adds `decision` with `state` (`approved`, `denied`,
`cancelled`, or `expired`) and `actor` (the deciding operator, or `system`
for expiry). [`contracts/v1/webhook-signature.json`](contracts/v1/webhook-signature.json)
is a synthetic secret, timestamp, body, and signature to test a receiver
against.

A failed `approval.requested` delivery (a network error, a timeout, a redirect,
or a non-2xx status) leaves the request pending with notification state
`failed`. It stays in the operator inbox, where it can be decided at once, and
maintenance retries it every 30 seconds while the request is pending and within
its lifetime. Settlement notifications are sent once, as for Ikat: a failure
never changes the recorded decision. Release requests follow the Ikat adapter:
agents' release requests wait in the operator console and are not published to
the channel, so the `release.*` events exist for parity but are not sent today.

### Why decisions are not taken over the webhook

A webhook is outbound only. Nebartva can prove to the receiver that a
notification is genuine, but it has no way to verify who answers: there is no
authenticated approver identity, no bound one-time decision nonce, and no
channel membership to check, as the Ikat adapter has. Accepting an approval
back over the same path would make every receiver, and anything that can
reach it, a second approval authority. So the notification carries no decision
nonce, the adapter refuses every interaction, and approvals happen in the
operator console behind its own login.

## Operator-channel approvals

An approval proof may name `{"adapter":"operator","target":"ui"}` instead of
an Ikat channel. The target must be exactly `ui`. Such a request goes only to
the operator console. Delivery succeeds at once, so the request is marked
`delivered` and never waits in the notification retry queue, and settling it
after a decision does nothing. It is approved or denied from the console like
any other pending request, and the pending approvals feed lists it without an
`origin_channel`. Any approval proof may name this channel; in practice
Ilekun names it for its bearer-token principals.

## Persistence and operations

SQLite runs with WAL, foreign keys, a busy timeout, and full synchronization.
It stores registrations, hashed service credentials, requests, immutable
validation snapshots, grants, notification history, authorization events, and
lifecycle audit. It never stores raw agent identity, callback credential
plaintext, service credential plaintext, private signing keys, or resource
credentials.

Online authorization events are retained for 90 days and pruned in bounded
batches. Request, validation, notification, decision, grant, revocation,
registration, key, and token-set history remains durable.

Request-attestation replay rows retain only a keyed equality fingerprint and
the recorded decision until the replay window closes. Raw session IDs,
assertions, bodies, and raw body digests are never stored.

The operator console uses React 19, Astryx's neutral light theme, and TanStack
Query. Its eight tabs cover the approval inbox, request history, active grants,
authorization history, services, the identity registry, approval readers, and
trust and limits (the operator policy).
Data refreshes every 15 seconds while the page is visible, with loading, error,
and retry states. The approval inbox is one sortable table of grant and release
requests; each row approves as requested, offers the other approval options
from a menu, or denies, and expands to show the full purpose and
service-provided additional data. Request history (`GET
/operator/api/requests`) lists every grant request and every request to
release a grant early, newest first, with its outcome, the option granted,
whether that grant is still active, and who decided it, filtered by agent,
service, kind, outcome, and time. A release reads as released, kept, pending,
or cancelled when its grant ended before anyone decided. A pending request
past its deadline reads as expired before the expiry sweep settles it.
Requests the service validation
callback rejects, and requests an existing grant already covers, are never
stored, so they do not appear. Grants show both service name and ID, mark
grants created by an operator standing override, and show when each grant was
last used. Idle time runs from the last allowed authorization, or from
approval for a grant with no recorded use.

Every tab with a filter uses one Astryx PowerSearch bar: free text plus
fields such as "Service: is any of SSH, Docs", "Outcome: is not granted", or
"Last used: before 7d ago". Times are typed relative (`7d`, `12h`, `30m`) or
as dates. The filters live in the address (`#grants?service.in=ssh&q=read`),
so a reload or a shared link reopens the same search; switching tabs keeps
each tab's filters. Grants and registrations filter the complete snapshot in
the browser. The two history endpoints filter in SQLite before cursor
pagination: each of their fields takes `field=a,b` (any of) and
`field_not=a,b` (none of), each occurrence its own clause; `q` is repeatable
free text over the endpoint's text columns; and `from` and `until` bound the
RFC 3339 time window.

The identity tab also lists configured principal issuers read-only, with their
status, agent ID prefix, runtime, and key count. Grant and history agent
filters include issuer principals that hold grants or pending requests.

Operators can approve, deny, revoke, enable or disable registrations, and add or
edit agents and services. The Approval readers tab adds, rotates, disables, and
deletes the credentials that dashboards use for the
pending-approvals feed; Nebartva generates each credential and shows it once.
Any disabled
registered agent can also be deleted (`POST /operator/api/agent-delete`) once it
holds no active grant and has no pending request. Deleting it removes its keys,
registration, and settled request, grant, and release history, and records an
`agent.deleted` audit event with the counts; its authorization checks stay in
the authorization history until they age out. Issuer principals are refused,
because their row is what keeps a disabled principal disabled. IDs are
immutable. Agent edits replace the active public-key set. Service edits preserve
credentials when their fields are blank; provided tokens replace the active set,
so include both old and new tokens when rotation overlap is needed. Callback
health reflects the last validation attempt, not a periodic probe. The service
form takes the callback origin and shows the derived validation and revocation
callbacks read-only, and the service list shows pending and abandoned revocation
pushes.

Startup imports legacy YAML service registrations into the database once.
Existing durable service registrations take precedence over YAML; subsequent
YAML changes do not rotate their credentials or edit their settings. After a
successful startup, remove the `services` section from YAML and manage services
through the operator editor. Callback credentials are resolved exclusively
from the database. Relay and audit service references are checked against that
registry at startup. Back up the database before migrating.

Agent registrations are database-owned too. The first successful bootstrap
imports legacy YAML agents and existing stored public keys, preserving durable
operator overrides. A transactional import marker prevents later YAML imports,
including recreation of deleted agents. Remove `agents` after that first
startup and manage registrations through the operator editor. Signer agent
references and issuer prefix collisions are checked against the database.
Enable/disable state remains durable. Registration saves
are audited without credential contents. Service registration material is
AES-GCM encrypted with a domain-separated key derived from
`identity.session_fingerprint_key`; preserve that key with database backups.
Changing it without re-encrypting saved registrations prevents startup from
recovering their credentials. SQLite schema version 3 adds these overrides;
older binaries reject this schema. Schema version 5 adds
`services.revocation_url` and the `grant_revocation_notifications` outbox;
opening a version 4 database migrates it in place, and version 4 binaries
reject a version 5 database. Grants revoked before the upgrade get no push.
Schema version 6 adds `grants.last_used_at`, stamped by every allowed
authorization (including services listed in `excluded_event_services`) and
rewritten at most once a minute per grant. The upgrade backfills it from the
newest retained allow event; older use pruned from history is unrecoverable,
so such grants show no recorded use. Version 5 binaries reject a version 6
database. Schema version 7 adds `grants.override_of`. The migration marks
existing operator overrides of time-limited requests that are unambiguous: a
label-less standing selection on a request that asked for finite access.
Earlier overrides of standing requests look like ordinary approvals and stay
unmarked. Version 6 binaries reject a version 7 database. Schema version 8
adds `request_attestation_replays.service_id`, the service that claimed each
attestation, which relayed attestations require. Rows written before the
upgrade carry no service and expire within minutes. Version 7 binaries reject
a version 8 database. Schema version 9 records completion of the one-time
agent registry import. Version 8 binaries reject version 9; rollback requires
the pre-upgrade database backup. Schema version 11 replaces
`services.validation_url` and `services.revocation_url` with
`services.callback_origin`. In one transaction on open, each row's origin
becomes the scheme and host (with any non-default port) of its stored
`validation_url`; the path, query, and `revocation_url` are dropped, both old
columns are removed, and a `service.callback_origin_migrated` audit event per
service keeps the previous URLs. A stored URL without an HTTPS origin stops
startup and leaves the database unchanged. The next startup reseals the
encrypted registration material with the origin. Every service then receives
validation and revocation callbacks only at the derived well-known paths, so
deploy those routes on every service before upgrading. Version 10 binaries
reject version 11; rollback requires the pre-upgrade database backup.

Agent allowlists are optional. Omitted or empty `agent_ids` on signer runtimes
and services, and `allowed_agents` on authority signer registrations, accept
any enabled, registered agent with a valid signed identity. A nonempty list
restricts that boundary to its listed agents. Trusted runtime/peer bindings,
service routes, signature verification, and online grant checks still apply.

## Enforcement

Nebartva has no migration or bypass mode. Every protected operation requires
both local service policy and a fresh online Nebartva allow immediately before
the resource boundary. Timeout, authority outage, malformed response, identity
failure, or no exact grant denies. Stale cached allows are forbidden.

Canary implements this contract on its actual `/mcp` resource boundary. The
`canary_read` tool binds the complete received JSON-RPC body and calls
`/v1/request-authorize` with a session check for every read. It returns the
fixed value after any strictly decoded allow, whether a session grant or the
agent's grant covers the session. Missing or duplicate attestations, a changed
wire body, a malformed response, denial, or authority outage never permits the
protected read. Grant requests and approval remain separate Nebartva
operations; the resource service never turns a denial into authority.

The E2E service applies the same boundary to a dynamic, non-secret `e2e.echo`
capability. The exact message is canonicalized during grant validation and
again at execution, so a grant for one test message cannot authorize another.

## Rollback

Application rollback uses the normal container deployment path with the
previous known-good application version. The database is persistent and schema
versioning fails closed if a newer schema is opened by an older binary.

Rolling back from schema version 8 to a version 7 binary needs the database
copy taken before the upgrade. Alternatively, set the schema version back with
`PRAGMA user_version=7` while the service is stopped: the only version 8
change is the extra `request_attestation_replays.service_id` column, which a
version 7 binary ignores.

Rollback does not undo completed resource effects. Resource services remain
responsible for cleanup or termination of work already started. The
deployment owns container replacement, persistent storage, networking,
backup, and rollback; this repository does not mutate production hosts
directly.

## Development

Go 1.25, Node.js 22.12 or later, npm, and Docker are required.

```bash
make fmt
make check
make build
```

`make check` runs formatting verification, `go vet`, unit and integration
tests, the race detector, and bounded fuzz smoke for identity and canonical
JSON. `make frontend` installs locked frontend dependencies, compiles the React
app into `internal/httpapi/ui`, and runs duration-filter tests. Generated assets
are checked in so direct Go builds embed a working dashboard. `make build`
rebuilds the frontend, compiles every command, and builds `nebartva:local`.
Docker builds also compile the frontend in a separate Node stage; Node is not
needed at runtime.

For frontend work, run `npm ci --prefix frontend`, then
`npm run --prefix frontend dev`. The app expects the existing authenticated
`/operator/api/` boundary on the same origin; use a development reverse proxy
when connecting Vite to a local Go server. Do not expose a development identity
header injector publicly.

Focused commands:

```bash
go test ./...
go test -race ./...
go vet ./...
go test -run='^$' -fuzz=FuzzCanonicalizeNeverPanics -fuzztime=5s ./internal/canonicaljson
go test -run='^$' -fuzz=FuzzVerifyNeverPanics -fuzztime=5s ./internal/identity
docker build -t nebartva:local .
```

Pushes and pull requests run the GitHub Actions workflow in
`.github/workflows/ci.yml`.

## Deployment

The deployment owns the container, mounts, persistent data, networks, reverse
proxy policy, startup coordinates, health checks, backups, and rollback. No
application secret belongs in commits, CI output, or pull-request text.

## Authenticated MCP discovery

Resource services use `POST /v1/request-authenticate` with their existing
service bearer credential to verify discovery requests without consulting
grants. The body contains `version: nebartva.request-authentication.v1`,
`request_attestation`, and `observed_request` with the same exact HTTP binding
used by request authorization. Success returns `authenticated: true`,
`agent_id`, `expires_at` (Unix seconds), and `retry: false`, alongside the
version. Denials return `authenticated: false` and a reason; they never convey
an authenticated agent identity.

Both endpoints share signature, registered-identity, freshness, and request
binding verification. They share the replay namespace, so a discovery proof
cannot be reused for execution. Repeated authentication requests are rejected;
clients must obtain a fresh signed request when retrying.

Both endpoints also accept a relayed attestation, which a registered relay
such as Ilekun sends after rewriting an agent's request. It may be up to
32 KiB, so services must pass the `Nebartva-Request` value through unchanged
and allow request headers of that size.

Services must take the requesting identity from Nebartva's answer, never by
decoding the attestation. Both endpoints accept `"include_principal": true`,
which adds the verified `principal` (`agent_id`, `runtime_id`,
`session_fingerprint`, and `relay_id` for relayed requests) to an allow or a
successful authentication. Without it the V1 answer shape is unchanged. A
service whose registration sets `expose_session_id` may also send
`"include_session_id": true` to receive the raw `session_id` in that
principal; any other service gets HTTP 400 `session_id_not_permitted`. A
service identity is refused even there, with HTTP 400
`service_identity_http_only`, after its attestation verifies: it has no
session, only the synthetic `service:<service_id>`, which is never disclosed. A
relay whose registration sets `expose_principal_on_denial` may send
`"include_principal_on_denial": true` to receive the principal on denials
too.

Services permit only MCP setup (`initialize`, and the 2026-07-28 protocol's
`server/discover` probe), `ping`, `notifications/initialized`, and `tools/list`
after authentication alone. Tool calls and other data or mutation
routes retain their existing grant checks. Tool-schema discovery is distinct
from domain discovery tools, such as listing a service's records, which still
require grants. Active bearer credentials retain their existing permissions.

## License

The Nebartva authority and its tools are licensed under the GNU Affero General
Public License v3.0 or later (AGPL-3.0-or-later); see [LICENSE](LICENSE).
The client libraries that other programs link against are licensed under the
GNU Lesser General Public License v3.0 or later (LGPL-3.0-or-later). Each of
these directories carries its own `LICENSE` (the LGPL) and `COPYING` (the GPL
it builds on): `client` and the internal packages it uses
(`internal/domain`, `internal/principal`, `internal/requestattestation`,
`internal/signingkey`), `go/nebartvaresource`, `pkg/filetransfers`,
`pkg/nebartvamint`, `python/resource`, `python/file-transfers`,
`rust/nebartva-client`, `rust/nebartva-resource`, `typescript/resource` and
`typescript/file-transfers`. The bundled Figtree font in the
operator UI is licensed under the SIL Open Font License 1.1; see
[frontend/public/licenses/OFL-1.1-Figtree.txt](frontend/public/licenses/OFL-1.1-Figtree.txt).
The frontend build writes the notices of every third-party package bundled
into the operator UI to
[internal/httpapi/ui/licenses/THIRD_PARTY_NOTICES.txt](internal/httpapi/ui/licenses/THIRD_PARTY_NOTICES.txt).
The operator UI serves both files under `/operator/licenses/`, and the
container image carries them, with the licence, in
`/usr/share/licenses/nebartva/`.
