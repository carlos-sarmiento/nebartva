# Service identities

A service identity is a first-party service, such as a job runner, that calls
another Nebartva-protected service as itself. It is separate from agents: it
has no session, no runtime, no local signer, and no approval channel of its
own. It holds its own private key and signs each request directly.

## Key type

Service identities sign with **ML-DSA-65** (FIPS 204) only. Ed25519 and the
other 256-bit curves are not accepted for service identities (the NSA's
post-quantum guidance excludes them). A public key is the 1952-byte raw ML-DSA-65
encoding, written as unpadded base64url. Its key ID is
`sha256:` followed by the unpadded base64url SHA-256 of those raw bytes.
Signatures are pure ML-DSA-65 with an empty context, 3309 bytes.

## Identity

- A service identity belongs to one registered service. Its ID is
  `service.<service_id>`, for example `service.agent-a`, and every answer and
  grant uses it as `agent_id`. The service ID must match
  `[a-z0-9][a-z0-9-]{0,63}` (no underscore); the management and authority
  services have none. The `service.` prefix is reserved: no principal issuer
  and no registered agent may use it.
- In the database a service identity is its own owner kind: requests, grants,
  and release requests carry `owner_kind` `service`, and triggers require
  the owner to exist as a service identity (or, for `agent`, as an agent).
- Verified principals report `runtime_id` `service` and a
  `session_fingerprint` derived with the authority's fingerprint key from the
  fixed session ID `service:<service_id>`. There is no request channel, and
  `include_session_id` never returns a session ID for a service identity, even
  where the destination's registration sets `expose_session_id`: both
  `/v1/request-authorize` and `/v1/request-authenticate` refuse it with HTTP
  400 `service_identity_http_only`, the same code that refuses a service
  identity on an MCP path, because the answer is the same: call the HTTP API,
  which needs no session ID. The refusal comes after the attestation verifies
  and before its replay claim, so a forged token only claims the service type
  and is refused exactly as it was before, with HTTP 400
  `session_id_not_permitted`. A service whose registration does not set
  `expose_session_id` is refused `session_id_not_permitted` before
  verification, like every other caller. Neither refusal consumes the
  attestation, and neither carries a principal.

Because these values already fit the principal grammar in
[resource SDK](resource-sdk.md) rule 6, resource services need no package
change to accept service identities on their HTTP APIs. A service tells them
apart by the `service.` prefix.

## HTTP only

MCP is for agents. A service identity never calls MCP: the authority's
`/mcp` and `/mcp/manage` refuse a service identity attestation with
`service_identity_http_only`. Services use HTTP APIs; a protected service
checks a service identity through `/v1/request-authorize` or
`/v1/request-authenticate` like any other principal, and the service
identity talks to Nebartva itself through the service listener routes below.
The resource packages enforce the same rule on every other service: from
`1.4.0`, a service identity on a service's MCP paths is 403
`service_identity_http_only` (see [resource SDK](resource-sdk.md)).

## Service identity attestation

A service sends one `Nebartva-Request` header holding a compact JWS:

- Protected header, canonical JSON, exactly
  `{"alg":"ML-DSA-65","kid":"<key id>","typ":"nebartva-service-identity+jws"}`.

- Payload, canonical JSON, exactly these members:

  | Member        | Value                                              |
  | ------------- | -------------------------------------------------- |
  | `version`     | `nebartva.service-identity.v1`                     |
  | `identity_id` | `service.<service_id>`                             |
  | `aud`         | destination service ID, or the reserved `nebartva` |
  | `request`     | the request binding, as in a request attestation   |
  | `jti`         | 22 to 128 characters                               |
  | `iat`, `exp`  | Unix seconds; `exp - iat` at most 60               |

- The whole token is at most 16 KiB.

The authority verifies it exactly as it verifies a request attestation:
enrolled and enabled identity, enabled key matching `kid`, signature,
freshness and future skew, audience, exact binding, and replay (the replay
namespace is `service:<service_id>`). Any failure is
`request_attestation_invalid`, or `request_binding_mismatch` for a binding
that differs. A service identity attestation can never be relayed and is
never accepted inside a relayed attestation.

## Enrollment

A service enrolls its own identity on the service listener with its service
token, with no approval step:

```http
PUT /v1/service-identity
Authorization: Bearer <service token>

{"public_keys": ["<ML-DSA-65 public key>"]}
```

- The first enrollment creates `service.<service_id>`, enabled, recorded as
  `enrolled_by: self`, and answers 201. Later calls answer 200.
- `public_keys` (1 to 8) replaces the key set. The same keys are a no-op. Any
  new key revokes the identity's live grants and denies its pending requests,
  so a rotated key starts with no access and requests it again.
- An identity an operator disabled stays disabled: enrolling never
  re-enables it.
- A disabled or archived service cannot authenticate, so it cannot enroll.
  The management and authority services get 403 `service_not_enrollable`.
- Archiving a service disables its identity, revokes its grants, and denies
  its pending requests. The identity cannot be enabled again while the
  service is archived.
- `GET /v1/service-identity` returns the caller's identity and key IDs, or
  404 `service_identity_not_enrolled`.
- Each enrollment is audited as `service_identity.enrolled`.

## Grants

A service identity holds **standing, agent-scoped grants only**. It requests
one on the service listener with both its service token and a service
identity attestation for audience `nebartva` over the exact request:

```http
POST /v1/service-identity/grant-requests
Authorization: Bearer <service token>
Nebartva-Request: <service identity attestation>

{"purpose": "...", "service": "hazel", "type": "hazel.access",
 "payload": {"resource": "hazel"}}
```

- The body takes `purpose`, `service`, `type`, `payload`, and an optional
  `request_expires_at`; unknown members are refused with 400. Asking for a
  session scope, `standing: false`, or a TTL fails with 422
  `service_identity_standing_only`.
- The attestation must name the identity of the service whose token is
  presented, or the answer is 403 `service_identity_mismatch`.
- The request goes to the operator console, which offers only the standing
  agent option. Approving anything else fails with
  `service_identity_standing_only`, and the database refuses a timed grant
  for a service identity.
- `GET /v1/service-identity/grant-requests/{request_id}`, authenticated the
  same way, returns `state` and, once approved, `grant_id` and
  `grant_active`. Another identity's request is not found.

## Operators

The console's Registry tab lists service identities with their status, key
count, and standing grant count. An operator can enable or disable one, and
delete one that is disabled and holds no live grants. Deleting removes the
registration and its keys; its settled requests and grants stay in history.
Keys are not edited in the console; the service enrolls them.

The management MCP has `list_service_identities` and `get_service_identity`
(`nebartva.agents.read`), `create_service_identity` for enrolling on a
service's behalf (`nebartva.agents.create`; the same rules as
self-enrollment, so only a registered, unarchived, non-reserved service, or
`service_not_enrollable`), and `update_service_identity`
and `delete_service_identity` (`nebartva.agents.manage`, with
`expected_etag`). Changes are audited as
`service_identity.registration_saved` or `service_identity.deleted`.
Disabling an identity or removing a key takes effect on the next request.

## Schema 16

Schema 16 replaced the schema 15 service principals. On upgrade it rebuilds
`requests`, `grants`, and `grant_release_requests` without the
`agents(id)` foreign key and with `owner_kind`, moves `service_principals`
to `service_identities` (`enrolled_by: operator`), deletes the keyless
`service.*` agent rows, revokes any live timed grant a service identity
held, and denies its pending timed requests. Standing grants carry over
unchanged, so a service that re-enrolls with the same key keeps them.
