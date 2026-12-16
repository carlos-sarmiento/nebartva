# Management MCP

Nebartva exposes management tools at `POST /mcp/manage`, separately from the
ordinary grant MCP at `/mcp`. Register it in Ilekun as `nebartvamanage`, with
kind `nebartva`, service ID `nebartva-manage`, transport `http`, and URL
`https://nebartva.example.test/mcp/manage`. Assign this server only to the agents
that should discover management tools. Assignment alone grants no management
capabilities.

## Independent grants

Every capability uses canonical payload `{}`. Each tool checks its own grant;
none of these capabilities implies another:

- `nebartva.audit.read`: `read_audit_log`, covering audit events,
  authorization decisions, and request history.
- `nebartva.services.read`: `list_services` and `get_service`, returning
  configuration without service or callback credentials.
- `nebartva.services.create`: `create_service`.
- `nebartva.services.manage`: `update_service`, `disable_service`,
  `enable_service`, `archive_service`, and `delete_service`.
- `nebartva.grants.manage`: `list_grants`, `list_requests`, `revoke_grant`,
  `revoke_grants`, `deny_request`, and `deny_requests`, across all owners.
- `nebartva.agents.read`: `list_agents` and `get_agent`, returning registered
  agents with their active public keys, and `list_service_identities` and
  `get_service_identity`.
- `nebartva.agents.create`: `create_agent` and `create_service_identity`.
  They register new IDs only and cannot change an existing registration.
- `nebartva.agents.manage`: `update_agent`, `disable_agent`, `enable_agent`,
  `delete_agent`, `update_service_identity`, and
  `delete_service_identity`.

Service identities (`service.<service_id>`, ML-DSA-65 keys) enroll themselves
over HTTP and hold standing grants only; they never call MCP. See
[Service identities](service-identities.md).

Request a finite session grant through the ordinary grant MCP. The callback
also supports approved agent-scoped standing grants. Tools check session
access, including any covering agent grant. Missing access returns
`nebartva_grant_required` with the exact service, type, payload, and scope.

## Service lifecycle and credentials

Create a service with an ID, display name, and HTTPS validation URL. Omitted
credentials are generated and returned only in the successful create response.
Supplied credentials are never echoed. Read tools never return credentials.
`expose_session_id` (default false) permits the service to ask for the raw
session ID in a verified principal (`include_session_id`; see
[raw session ID](request-attestation.md#raw-session-id)); read tools report it
and every change is audited. `expose_principal_on_denial` (default false)
permits a relay service to ask for the verified principal on denials
(`include_principal_on_denial`); it is refused for a service that is not a
request signer with `allow_relay`. `list_agents` (default false) permits the
service to read every registered agent ID through
[`GET /v1/agents`](../README.md#http-and-mcp-surfaces); it is a separate
permission, so a service that may read grants cannot enumerate agents without
it, and every change is audited on its own.
An edit preserves omitted settings and credentials; a supplied token list
replaces the active set. Include old and new tokens together when rotating
with an overlap period.

Read `get_service` for its current `revision`, then pass `expected_revision`
with every edit or lifecycle action. Stale changes fail. Creation uses the
service ID for uniqueness; repeating a successful create does not rotate its
credentials or return them again.

Disabling blocks authentication and new access but preserves existing grants.
Archiving is terminal: it disables tokens, revokes active grants, denies
pending access and release requests, and preserves history. An archived service
stays archived across restarts. Permanent deletion requires a disabled service
with no live grants or pending requests, and whose identity's revoked grants
have reached every destination (`service_revocations_undelivered` while a
revocation callback is pending or retrying). It removes settled service records;
audit and authorization history remain. Services referenced by startup policy
cannot be deleted. The authority and management service IDs are reserved.

## Agent registrations

`create_agent` registers an agent ID with one to 32 ML-DSA-65 public keys (the
raw 1952-byte key as base64url, no padding, 2603 characters), the same
registration the operator editor makes. Deprecated Ed25519 keys (43
characters) are still accepted. Ed25519 is accepted only until existing runtimes migrate; it will be removed. The agent can
sign requests as soon as the call returns. It defaults to enabled. Creation
refuses an ID that already exists, so it never replaces another agent's keys.

IDs are 1–64 characters of `a-z`, `0-9`, `_`, and `-`. Issuer-prefixed
principals (dotted IDs such as `ikat.<user>`) are not registrations: their issuer
signs for them, so they have no keys to enroll. They are refused, and the read
tools do not list them. Switch them off in the operator editor.

Read tools return `etag`, a fingerprint of the enabled state and active key set.
Pass it as `expected_etag` with every edit, disable, enable, or delete; a change
made against a stale read fails with `agent_etag_conflict`. `update_agent` keeps
omitted settings. A supplied `public_keys` list replaces the active set: to rotate,
save the old and new keys together, move the agent to the new key, then save
only the new one.

Adding a key starts the agent's access over. When `update_agent` saves any key
the agent did not already have, the same transaction revokes every live grant
the agent holds and denies its pending access and release requests; the
response reports `revoked_grants`, `denied_requests`, and `denied_releases`.
Otherwise `nebartva.agents.manage` would let its holder enroll a key it controls
on a more privileged agent and use that agent's approved access. The agent asks
for its grants again under the new key, and a person approves them. Removing
keys or changing only `enabled` revokes nothing. The operator editor is a
person acting directly and keeps its grants on a key change.

Disabling refuses every signature the agent makes, so its stored grants cannot
be used. Deletion requires a disabled agent with no live grants or pending
requests, and removes its keys and settled grant and request history; agents a
request signer allows cannot be deleted. A caller can never change or delete
its own registration, so a management grant cannot be used to swap in keys or
lock the caller out. Every change is audited under the calling agent, and saved
public keys are recorded in the audit event.

## Grants, denials, and history

Management revocation is immediate, regardless of the grant's owner, and uses
the normal revocation notification outbox. Bulk mutation requires an explicit
`agent_id`, `service_id`, both together, or `all: true`. Empty selectors fail.
A reason is required. Denial accepts access requests, release requests, or both.
Denying a release request leaves its grant active; revoking the grant removes
access immediately.

History tools accept `limit` (1–100), opaque `cursor`, RFC3339 `from` and
`until`, `filters` containing arrays, and `search` terms. Tool descriptions list
supported filters. Append `_not` to a filter name to exclude values. Continue
with the returned `next_cursor`.

## Authentication and deployment

Discovery exposes only tool schemas. Execution requires one exact-body-bound
`Nebartva-Request`, addressed to `nebartva-manage`, and a live matching grant.
Local and Ilekun-relayed attestations use the existing authority verifier.
Bearer tokens, browser/operator headers, and legacy agent sessions do not
authorize these tools. Replayed attestations never execute another operation;
retry with a fresh attestation and re-read revisions after an uncertain write.
Actions are audited under the verified agent identity.

Schema 10 adds archive state and revisions. The daemon creates the management
resource and its distinct encrypted service/callback credentials once; later
starts preserve its state. Its callback origin is always the origin of
`server.public_origin`; a startup moves an existing registration to it. Its
callbacks are therefore `POST /.well-known/nebartva/validate` and
`POST /.well-known/nebartva/revocations` on that origin, served only by the
service listener. Both accept only its dedicated callback credential.
Revocation pushes are acknowledged with 204 and ignored, because management
authorization reads grants on every call. The reverse proxy must route both
exact well-known paths on Nebartva's host to the service listener; on the
public listener they would reach operator sign-in.
Back up the database and runtime config before upgrading: older binaries
reject schema 10 and require the pre-upgrade database to roll back. The
existing exact MCP routing rule must also expose `/mcp/manage` to the public
listener.
