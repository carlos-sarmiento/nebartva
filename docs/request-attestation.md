# Nebartva request attestation

This document defines the reusable identity and exact-request authorization
path for agent-controlled CLIs, MCP clients, and resource services.

## Boundary and protocol

Every token on this path is a compact ML-DSA-65 (FIPS 204) JWS with header
`alg` `ML-DSA-65`. Agent, principal-issuer, and request-signer public keys are
the raw 1952-byte ML-DSA-65 key as unpadded base64url (2603 characters), and a
`kid` is `sha256:` and the unpadded base64url SHA-256 of that raw key. The
verifier is chosen by the registered key's type and the header `alg` must
match it. Ed25519 keys (`alg` `EdDSA`) are deprecated: Ed25519 is accepted
only until existing runtimes migrate; it will be removed.

OpenClaw signs a canonical `nebartva.local-session.v1` compact ML-DSA-65 JWS
with the logical agent and session IDs, trusted runtime ID, issued and expiry times,
the fixed `nebartva-local-signer` audience, and, optionally, the session's
approval channel (see
[Authority MCP over request attestation](#authority-mcp-over-request-attestation)).
Its private key remains inside OpenClaw. The assertion is projected only
through the managed `NEBARTVA_SESSION_ASSERTION` environment variable and is
refreshed by the normal per-turn identity lifecycle.

OpenClaw separately signs `nebartva.approval-session.v1` proofs for the fixed
`nebartva-authority` audience. Those proofs contain the approval channel from
the live trusted runtime context, are projected through the managed
`NEBARTVA_APPROVAL_ASSERTION` environment variable, and are sent only to
Nebartva authority grant endpoints in `Agent-Approval-Assertion`. They are
never nested in request attestations or sent to resource services. The
authority rejects signer-audience assertions, and the signer rejects
authority-audience proofs. A request body, MCP argument, or unsigned header
cannot select or override the channel.

The local `nebartva-request-signer` owns a separate ML-DSA-65 key. It accepts one
strict JSON request on `/run/nebartva/request-signer.sock`, validates Unix peer
credentials against its local runtime/UID mapping, and verifies the local
assertion using public keys fetched from Nebartva's live identity registry.
There are no local agent lists, service registrations, method lists, or path
patterns. The `service_id` wire field names the destination's Nebartva
service ID directly, including the reserved `nebartva` ID. Older socket clients
may send `service_alias` instead; supplying both fields is rejected. A signature
proves identity and binds bytes; the destination and Nebartva decide access.
The signer hashes supplied body bytes itself, generates a random `jti`, and
returns a 30–60 second `nebartva.request-attestation.v1` JWS.

Configure `authority_url` as Nebartva's canonical HTTPS origin (matching its
`server.public_origin`). The signer calls
`GET /v1/signing-keys/{agent_id}` for each signing request. It authenticates
with its existing private signing key, using
`Authorization: NebartvaSigner <compact JWS>`. Nebartva verifies this proof
against the enabled request-signer registration and its overlapping public
keys. No additional account, bearer token, or agent credential is needed.

The dedicated `nebartva.signing-keys-proof.v1+jws` type binds `signer_id`,
`aud` (the authority origin), `method` (`GET`), the exact `path_query`, `iat`,
and `exp`. Its maximum lifetime is 30 seconds. It cannot authenticate an agent,
request a grant, or authorize any resource operation. Repeating the same key
read within that lifetime has no side effects and needs no replay record.
The proof is never returned to socket clients. The endpoint exists only on
the service listener; service bearer tokens do not authenticate it.

The response contains only `enabled`, `public_keys`, and `runtime_id` (empty
for ordinary registered agents). Issuer principals use their issuer's keys
and runtime, with the same precedence and per-principal disable switch as
Nebartva's own verifier. Private keys and service credentials are never returned.

Key responses are not cached. Key rotation and identity disabling therefore
take effect on the next lookup without a signer restart. Timeouts, redirects,
invalid TLS, malformed or oversized answers, and unavailable or disabled
identities reject signing. Nebartva independently rechecks the live identity
when the destination asks for authorization. Local runtime/UID mappings,
private key material, socket settings, and size/lifetime bounds remain local.

The attestation binds the nested local assertion, signer and key, authenticated
service audience, exact method and path/query, allowlisted semantic headers,
body SHA-256, optional application idempotency key, `jti`, `iat`, and `exp`.
Resource services never read an approval channel from the nested assertion,
and the service grant endpoints do not accept it. Neither assertion nor the
request body is logged, persisted, echoed in an error, or exposed through a
debug representation.

The resource service computes the observed binding from the request it
actually received, applies local policy, and calls authenticated
`POST /v1/request-authorize`. Nebartva independently verifies both signatures,
registrations and relationships, audience, clocks, the exact observed binding,
capability, scope, live grant, and replay state. Identity and integrity do not
grant authority:

```text
resource local policy AND fresh Nebartva allow
```

The local assertion is never accepted on a remote API. Authority or signer
outage, malformed response, clock failure, unavailable key material, socket
failure, or any mismatch denies.

## Registering an agent or resource

For an ordinary agent, register its public session-signing key and enabled
identity in Nebartva's operator editor. Keep the private key in the trusted
runtime's existing encrypted storage. For an issuer principal, configure its
issuer key and runtime in Nebartva instead. Do not copy either public key into
the request signer. The next signing request reads the current registration;
adding an agent or rotating its key needs no signer configuration change or
restart.

An existing runtime needs no additional signer entry when adding an agent.
Only a new trusted runtime or Unix UID needs a local `runtimes` mapping. The
signer's own public key must remain registered as an enabled request signer
in Nebartva; that registration authenticates both key lookups and attestations.

Register the resource service and its callback origin in Nebartva (the
service must serve `/.well-known/nebartva/validate` and
`/.well-known/nebartva/revocations` there), then
set the caller's `service_id` to that exact registry ID. An HTTP MCP client
configuration names it, for example `nebartva: {kind: resource, service_id:
ilekun}`; the proxy uses
`--service-id ilekun`; `nebartva-http` uses `--service ilekun`. Keep the HTTPS
URL or service-origin binding in the caller so it sends the request to the
intended destination. No signer service, method, or path entry is required.
The resource still checks local policy and obtains a fresh Nebartva decision
for every protected operation.

## Principal issuers

A configured principal issuer signs local-session assertions, approval proofs,
and legacy V1 tokens for every agent ID under its `agent_id_prefix`. Nebartva
verifies those with the issuer's keys only, never the agent registry, and
requires `runtime_id` to equal the issuer's `runtime_id`. All other checks are
unchanged. A request signer that signs for issuer principals, such as
Ilekun's own signer, lists the issuer runtime in `allowed_runtimes` and leaves
`allowed_agents` empty. See the README's
[Principal issuers](../README.md#principal-issuers) section for configuration.

Approval proofs may name `{"adapter":"operator","target":"ui"}`, which sends
the approval to the operator console only.

The operator can disable one issuer principal, for example
`ilekun.dev-laptop`, from the identity tab or `POST
/operator/api/agent-state`. Every proof its issuer signs for that principal
then fails, while the issuer's other principals keep working.

## Verified principal in answers

Services must take the requesting identity from Nebartva's answer, never by
decoding the attestation: a relayed attestation does not carry the principal
where a request attestation does. Both endpoints accept the optional request
field `"include_principal": true`. An allow from `/v1/request-authorize`, or a
successful `/v1/request-authenticate`, then carries:

```json
"principal": {
  "agent_id": "build-bot",
  "runtime_id": "openclaw",
  "session_fingerprint": "<keyed session fingerprint>",
  "relay_id": "ilekun"
}
```

`relay_id` appears only for a relayed attestation, whose principal is the
inbound one. `session_fingerprint` is the keyed fingerprint validation
callbacks already receive; the raw session ID is returned only to a service
permitted to ask for it (see [raw session ID](#raw-session-id)). Denials never
carry a principal. Without the field the answer keeps the V1 shape, because
deployed services decode answers strictly, and an authority without this
support rejects the unknown request field, so send it only after the
authority is upgraded. Like `response_detail`, `include_principal` is part of
the replay fingerprint.

The Go client (`client.DecodeAuthorizationResponse`), the Rust client
(`AuthorizationRequest::with_principal`), and the Python resource package
[`nebartva-resource`](../python/resource/README.md) support it.

Deploy order matters. A service that adopts `include_principal` needs an
authority that supports it first. An older authority decodes request bodies
strictly and rejects the unknown field, so every check fails: the Python
helper reports 503 for every signed request, discovery included. Upgrade the
authority, then roll out services one at a time.

### Raw session ID

A service that keys its own records by the session ID the runtime handed out
(for example, a job runner that keys runs by the
`session_id` its agent runtime returns) may ask for it instead of decoding the attestation.
Both endpoints accept `"include_session_id": true` together with
`"include_principal": true`. An allow or a successful authentication then adds
the raw ID to the principal:

```json
"principal": {
  "agent_id": "build-bot",
  "runtime_id": "openclaw",
  "session_fingerprint": "<keyed session fingerprint>",
  "relay_id": "ilekun",
  "session_id": "session-00000000-0000-0000-0000-000000000001"
}
```

`session_id` is the session the fingerprint is derived from: the inbound
session for a relayed attestation, so a relay never changes it. It is a
non-empty string of at most 512 bytes. Denials never carry a principal.

The authority honours the field only for a service whose registration sets
`expose_session_id` (default false; the operator registration editor and the
management `create_service` and `update_service` tools set it, and every
change is audited as `service.session_id_exposure_changed`). For any other
service, or without `include_principal`, it refuses the request with HTTP 400
before verifying the attestation, so the attestation is not consumed:

```json
{"version": "nebartva.request-authorization.v1", "allowed": false,
 "expires_at": null, "reason": "session_id_not_permitted", "retry": false}
```

`/v1/request-authenticate` answers `{"version":
"nebartva.request-authentication.v1", "authenticated": false, "reason":
"session_id_not_permitted", "retry": false}`. Without `include_principal` the
reason is `session_id_requires_principal`. A refused authorization is
recorded in the authorization history. `include_session_id` is part of the
replay fingerprint. The resource packages expose it as an
`include_session_id` option and map the refusal to 500
`session_id_not_permitted`.

A service identity is the exception: it has no session at all, and its session
ID is the synthetic ``service:<service_id>`, which is never disclosed. On a
registration that does set ``expose_session_id` it is refused only after its
attestation verifies, and with the reason that says what to do instead:

```json
{"version": "nebartva.request-authorization.v1", "allowed": false,
 "expires_at": null, "reason": "service_identity_http_only", "retry": false}
```

That is the reason a service identity is refused on an MCP path; here too the
answer is to call the service's HTTP API, which needs no session ID. A token
that merely claims the service type in its header never reaches this refusal:
verification fails first, and it is refused `session_id_not_permitted` like
any other bad attestation that asks for the opt-in, so nothing is learned
without verifying. The refusal consumes nothing, carries no principal, and is
recorded in the authorization history; the packages map it to 403
`service_identity_http_only` with no reason. A service identity whose
registration does not set `expose_session_id` is refused
`session_id_not_permitted` before verification, like every other caller.

### Principal on denials

A relay that also signs its own requests (Ilekun) may need to know who a
denied request came from. `/v1/request-authorize` accepts
`"include_principal_on_denial": true` together with
`"include_principal": true`. A denial issued after the attestation verified
(for example `no_matching_grant`, `payload_invalid`, or the agent-scope
rejection) then carries the same `principal` an allow would, including
`session_id` with that opt-in. A denial before verification (an invalid,
expired, or replayed attestation) has no principal to return.

The authority honours the field only when the calling service's registration
sets `expose_principal_on_denial` (default false) and the service is also a
request signer with `allow_relay` and the same ID. The registration editor and
the management tools refuse to set the flag for any other service
(`principal_on_denial_requires_relay`), and every change is audited as
`service.principal_on_denial_exposure_changed`. Otherwise, or without
`include_principal`, the request is refused with HTTP 400
`principal_on_denial_not_permitted` (or
`principal_on_denial_requires_principal`) before the attestation is verified.
The opt-in is part of the replay fingerprint. The resource packages expose it
as `include_principal_on_denial` and return the principal as
`ResourceError.principal`.

### Originating request channel

An authorization request may set `include_request_channel: true` to receive
`request_channel` on an allow, when the verified session identifies an
originating channel. This opt-in is part of the replay fingerprint. Denials,
requests without the opt-in, and sessions with no originating channel omit the
field. Raw session IDs remain private. Deploy this authority change before
resource services start sending the opt-in.

The authority derives provenance from the verified local session of both direct
and relayed attestations, using the agent runtime's session grammar. `ikat-<uuid>` and
`ikat-<uuid>-<uuid>` identify `ikat:<first-uuid>`. A final
`-subagent-<uuid>` identifies `ikat-subagent:<first-uuid>`. Other canonical
`<source>-<key>` sessions identify `<source>:<key>`, or
`<source>-subagent:<key>` with that suffix. UUIDs must be lowercase. Bare UUIDs,
reserved sources (`ikat`, `subagent`, `webhook`, `memory`, `lossless`) outside
the recognized Ikat forms, hashed keys, malformed IDs, and internal
memory-flush or lossless-recall workers have no channel.

This is provenance, not an approval destination or permission. Resource
services compare requested provenance with this verified answer and continue
requiring their ordinary online grants and local policy.

## Relayed attestations

A relay rewrites an agent's request before forwarding it to a Nebartva-aware
upstream, for example by stripping a tool prefix or changing the path. The
agent's attestation names the relay as its audience and binds the bytes the
relay received, so it cannot authorize the rewritten request. The relay
instead sends a relayed attestation in the same `Nebartva-Request` header.

It is a compact ML-DSA-65 JWS with `typ` `nebartva-relayed-attestation+jws`, up
to 32 KiB. Every other token keeps the 16 KiB bound. The payload has exactly
these fields, in this order:

```json
{
  "version": "nebartva.relayed-attestation.v1",
  "relay_id": "ilekun",
  "aud": "notes",
  "inbound": "<the agent's request attestation>",
  "request": {"method": "POST", "path_query": "/mcp", "headers": {}, "body_sha256": "..."},
  "jti": "<22 to 128 characters>",
  "iat": 1788100001,
  "exp": 1788100031
}
```

Relay permission belongs to the existing signer registration:

```yaml
request_attestation:
  signers:
    - id: ilekun
      enabled: true
      allow_relay: true
      public_keys:
        - <base64url ML-DSA-65 public key>
      allowed_runtimes: [ilekun]
```

`allow_relay` defaults to false. The signer ID also identifies its inbound
service, which must exist in the database. There is no separate `relays` key,
inbound service setting, or destination allowlist. A relay may reach any
registered, enabled destination, or the reserved authority audience `nebartva`,
but cannot relay to itself. Grant authorization still applies at the destination.
List only upstreams that take identity from `include_principal`; see
[Services that still decode attestations](#services-that-still-decode-attestations).

`POST /v1/request-authorize` and `POST /v1/request-authenticate` dispatch on
the token's `typ`. For a relayed attestation Nebartva:

1. strictly decodes the outer token and verifies it with the enabled signer's
   keys, requiring `allow_relay: true`;
2. requires `aud` to be the authenticated destination, distinct from the
   relay's signer ID;
3. requires the outer token to be fresh, with `exp - iat <= 60` and the usual
   clock checks;
4. compares the outer `request` binding with the observed request exactly;
5. verifies `inbound` as an ordinary request attestation for the relay's
   signer ID, evaluated as of the outer `iat`, without comparing its
   binding to the observed request. The outer token must therefore have been
   minted while the inbound attestation and its nested local assertion were
   valid: `inbound.iat - skew <= outer.iat < inbound.exp`. The upper bound is
   strict, matching every other expiry check: an outer `iat` equal to
   `inbound.exp` is rejected. The inbound token itself may have expired by
   the time the upstream checks;
6. requires the service with the relay's signer ID to be enabled, and to have
   already consumed the inbound attestation with successful authentication or
   allowed authorization. Otherwise it denies with `relay_inbound_unconsumed`,
   or with `request_attestation_invalid` when the inbound service is disabled
   or unknown. Disabling the inbound service therefore stops every relayed
   request at once. A relayed token presented before the relay's own check
   is denied without claiming its `jti`, so it can be retried;
7. takes the principal from the inbound attestation's local assertion.

The replay key is `relay:<relay_id>` and the outer `jti`, in the shared replay
table. Signer IDs cannot contain a colon, so the two never collide. The inbound
`jti` is not claimed again: the relay already consumed it with its own
authentication or authorization call, and one inbound request may produce
several relayed requests. The replay fingerprint adds the relay ID and key and
the inbound signer, `jti`, and binding, and the row lasts as long as the outer
token. Every replay row records the service that claimed it, and rows are kept
for one minute past their attestation's expiry plus the clock skew, so a relay
can still prove consumption until its last relayed token expires. An exact
retry returns `retry: true`, and any changed input with the same outer `jti`
denies as `replay_conflict`.

Nebartva cannot check that the rewrite was faithful. A relay is trusted to
forward only what the agent asked for, and only within the freshness window of
a real inbound request to the relay's own service. That trust is why relays
require the explicit `allow_relay` flag. The outer signer's agent and runtime
restrictions apply to its direct attestations; the original inbound signer
checks the nested principal when relaying.

Resource services must pass the header value to Nebartva unchanged, accept
request headers of at least 32 KiB, and take identity from `include_principal`.

### Services that still decode attestations

A service that decodes `Nebartva-Request` itself, for example to read the
agent ID after an allow, does not understand relayed attestations, may cap the
header at 16 KiB, and may reject issuer agent IDs such as
`ilekun.dev-laptop`. A relay must not list such a service, and token
principals must not be pointed at it, until it takes identity from
`include_principal`. Check a service before relaying to it.

[`pkg/nebartvamint`](../pkg/nebartvamint/README.md) mints every token in this
document, including relayed attestations.

## Authority MCP over request attestation

The authority's own MCP endpoint (`POST /mcp` on the public listener) also
accepts a `Nebartva-Request` header, so a relay such as Ilekun can forward
`list_services`, `request_grant`, `grant_status`, and `release_grant` for an
agent that sends it nothing beyond its ordinary request attestation.

The authority's audience is the reserved service ID `nebartva`. No service may
be registered under it: configuration and dashboard registration reject it,
and a service row that already carries it cannot authenticate. Signers may
attest any audience, including `nebartva`, without a service allowlist. Signers
with `allow_relay: true` may relay to that audience too.

The header carries either:

- a relayed attestation with `aud` `nebartva`, which requires `allow_relay`
  on its signer; the service with that signer's ID must already have consumed
  the inbound attestation, exactly as for
  [relayed attestations](#relayed-attestations); or
- a request attestation with `aud` `nebartva`, signed by an enabled
  registered signer for the asserted agent and runtime.

The public listener accepts request headers up to 64 KiB, so a relayed
attestation of up to 32 KiB fits.

The authority verifies it exactly as `POST /v1/request-authenticate` does:
both signature layers, registrations, freshness, and the binding of the
request it received. The observed binding is the method, the path and query
(`/mcp` unless a proxy rewrites it), the `content-type` and `idempotency-key`
headers when sent, the SHA-256 of the exact body bytes, and the
`Idempotency-Key` value. The authority then claims the `jti` in the shared
replay table under service `nebartva`, so every call needs a fresh
attestation: a repeat is denied as `replay_detected`, and a changed request
with the same `jti` as `replay_conflict`. The replay table has no foreign key
to services, and no service row is created.

When the header is present it is the only identity source for the call:
`Agent-Session` and `Agent-Approval-Assertion` are ignored, and an empty,
repeated, or invalid header denies. The principal is the verified agent ID
and keyed session fingerprint of the local assertion. `request_grant` routes
the approval to the local assertion's `approval_channel`; a headless
assertion without one fails with `approval_channel_required`. The other tools
need only the identity. `initialize`, `tools/list`, `skills/list`, and
`resources/read` stay unauthenticated. Denials reuse the existing reason codes:
`request_attestation_invalid`, `request_binding_mismatch`,
`relay_inbound_unconsumed`, `replay_detected`, `replay_conflict`,
`approval_channel_required`, and `authority_unavailable`.

The optional local-assertion claim follows `aud`, with the same shape and
validation as an approval proof's `approval_channel`:

```json
{
  "version": "nebartva.local-session.v1",
  "agent_id": "build-bot",
  "session_id": "synthetic-logical-session",
  "runtime_id": "openclaw",
  "iat": 1788100000,
  "exp": 1788100300,
  "aud": "nebartva-local-signer",
  "approval_channel": {"adapter": "ikat", "target": "synthetic-channel"}
}
```

It is `{"adapter":"operator","target":"ui"}` or an Ikat channel with a target
of 1 to 256 bytes, and is omitted for headless sessions. Any other unknown
claim is still rejected. Only the authority's MCP endpoint reads it; resource
services, the service grant endpoints, and the version string are unchanged.
Request signers verify and nest such assertions unchanged. Signers and the
authority decode local assertions strictly, so both must run a version that
knows the claim before any runtime mints it; until then every attestation
nesting such an assertion is rejected, for every service.

Token principals keep using `Agent-Session` and `Agent-Approval-Assertion`
without `Nebartva-Request`; that path is unchanged.

## Local signer rejection diagnostics

Signer errors use the existing `nebartva.signer.v1` error envelope:

```json
{"version":"nebartva.signer.v1","error":"request_rejected"}
```

Invalid assertions, unauthorized runtime/UID pairs, invalid request bindings,
and failed identity-key lookups receive this same minimal error. The signer no
longer reports `service_not_registered`: it has no service registry. Unknown
or disabled destinations are rejected centrally when access is requested or
authorized. Signing alone grants no access. `peer_rejected` still means Unix
peer credentials could not be read. No rejection includes an assertion,
attestation, request body, or raw verifier error; clients must treat every
error as a denial.

## Replay and resource effects

The first authorization for `signer_id + jti` atomically records a keyed
fingerprint covering the authenticated service, principal, session, runtime,
signer key, observed request, canonical capability, effective scope, the
`allow_field_subset` and `allow_target_subset` opt-ins, optional
`response_detail`, and operation metadata together with the decision. An
omitted scope is fingerprinted as `session`, and `allow_agent_fallback` is
fingerprinted as false because it no longer changes any decision, so spelling
the same session ask differently is still an exact retry. An exact retry by
the same service returns that decision with `retry: true`. Reusing the `jti`
with any changed input denies as `replay_conflict`. Concurrent duplicates
converge on one row.

An agent is intentionally allowed to request another attestation and receive a
new `jti`; executable or socket-protocol secrecy is not a control. Resource
services therefore own effect idempotency. Creates require an operation
idempotency key. Updates require both idempotency and an expected revision.
Repeated reads or uses remain constrained by resource policy and the approved
grant window. Nebartva does not implement use counters.

An exact retry returns its recorded decision even if a grant was revoked after
that decision. Any new `jti` performs a fresh live-grant check and observes the
revocation immediately. Replay rows are pruned in bounded batches after their
short expiry window; authorization audit follows the configured 90-day policy.

## Secret-bearing requests

The signer binds final wire bytes but is not a secret store. A client handling
secret-bearing fields must encrypt them for the resource service, or replace
low-entropy material with a service-keyed commitment, before asking for an
attestation. For example, a password-broker client can HPKE-encrypt fields to
the broker first, so the signer binds ciphertext and Nebartva sees only
non-secret capability metadata plus keyed equality fingerprints.

Raw bodies and raw body digests are excluded from durable authority audit. A
raw digest of low-entropy secret material can enable guessing and must not be
treated as safe merely because it is a hash.

## Configuration ownership and rotation

`contracts/v1/request-signer-config.yaml` and
`contracts/v1/nebartva-config.yaml` are synthetic executable examples. A
deployment should provide separate protected files for the authority and
signer. The OpenClaw session key remains owned by OpenClaw; the request-signing
private key is owned only by the signer; only public keys cross boundaries.
Every credential-bearing file must be a bounded, single-linked, owner-only
regular file opened without following symlinks.

Rotation uses overlapping active public keys. Add and deploy the new public
key before switching the private signer, verify both paths, then remove the old
public key after all old assertions or attestations expire. A removed key fails
on the next request.

## Migration and rollback

For the signer simplification, deploy the authority's signing-key endpoint
first. Replace the signer's `agents` and `services` sections and runtime
`agent_ids` with `authority_url`, retaining runtime/UID
mappings. Removed fields are rejected by strict YAML decoding. Ensure existing
clients pass the destination service ID through `service_id`/`--service`;
any former alias differing from its service ID must be updated. Deploy the
signer with this configuration only after the endpoint is reachable with its
registered signing key. A signer rollback requires restoring its previous
configuration, including key copies and service policy.

Roll out in dependency order: central Nebartva support, local signer with
synthetic verification, OpenClaw signer and approval assertions, then one
resource client at a time. Deploy a signer accepting `service_id` before
updating clients to emit it. The proxy accepts `--service-id`; its old
`--service-alias` flag remains input compatibility only, and both flags together
are rejected.

`nebartva-mcp-proxy` keeps V1 only through the explicit
`--identity-mode legacy-v1`; request-attestation mode never silently falls
back.

Rollback a consumer to its explicit V1 mode before stopping the signer. Rolling
back Nebartva requires preserving the schema-v2 database; older binaries reject
it rather than opening it unsafely. Rollback never undoes resource effects, so
resource-specific idempotency and cleanup remain authoritative.
