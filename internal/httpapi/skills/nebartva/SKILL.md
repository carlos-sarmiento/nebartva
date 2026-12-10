---
description: Request, inspect, reuse, and release Nebartva capability grants, and use its signed HTTP and MCP proxy CLIs.
name: nebartva
---

# Nebartva

Use Nebartva to obtain the exact capability grant required by another service.

## Grant workflow

1. Call `list_services` with `{}` when the Nebartva service ID is unknown. Use
   the returned `id` as `request_grant.service`; an MCP connection name may
   differ. Disabled services appear with `enabled: false` and cannot accept
   grants.
2. Call `grant_status` and reuse an active grant whose service, type,
   payload, and lifetime cover the operation. Services check the current
   session: a session grant covers only the session that requested it, and an
   agent grant covers every session of this agent.
3. When a service returns `nebartva_grant_required` or `grant_required`, use
   its service ID and capability type, then follow that service's documentation
   for the exact payload, scope, standing, and TTL requirements. Add a concise
   purpose describing the intended operation. Do not broaden the payload or
   request standing access unless the service requires it.
4. Treat a pending request only as a request awaiting human review. Poll
   `grant_status` at a reasonable interval and do not retry the protected
   operation until the grant is active.
5. Retry the original service operation without changing its arguments.
6. Call `release_grant` when the task no longer needs a grant. Every early release
   requires human approval; a pending release does not revoke access.

`service_not_registered` means the requested ID is absent from Nebartva's
registry; check `list_services` for the correct ID. `service_unavailable` means
the registered service is disabled or its validation callback could not be
reached or used. Stop and report that condition instead of retrying grants.
`validation_rejected` includes a message when the service supplies an
allowlisted reason, such as an allowed TTL range or required scope. Follow that
message when retrying. If it includes `suggested_grant`, copy its exact
`service`, `type`, `payload`, `scope`, `standing`, and optional `ttl_seconds`
into a new `request_grant` call with a purpose. An unknown callback reason is
treated as a service failure. Other grant errors include a safe explanation of
the relevant fields or operator action.

Approval identity and channel come from the verified request: the approval
proof, or, when the call arrives through a relay such as Ilekun, the signed
session of its request attestation. A session without an approval channel
gets `approval_channel_required`; report that instead of retrying. Do not add
an agent identity, token, or approval channel to the grant arguments. A denial,
expiry, or revocation is a stopping condition unless the user changes the
requested operation.

## Signed HTTP calls

Use `nebartva-http` when an agent must send a request-attested HTTP call to a
Nebartva-protected service. Supply the Nebartva service ID, method, URL,
headers, and body using the CLI's installed help. Let the signer bind the exact
request; do not replay or edit an attestation. Keep secrets out of command-line
arguments and diagnostic output.

For file transfers, `nebartva-http download --metadata transfer.json --file
destination` verifies the file and then releases the transfer itself, so do not
call `files_release_transfer` after it. A diagnostic that the transfer was not
released is not a failure; the file is complete and the transfer expires on
its own. Pass `--keep` only to read the same transfer again. After
`nebartva-http upload`, call the consuming domain tool; release the upload
yourself only if you abandon it. Each service's `skill://nebartva/file-transfers`
resource has the full steps.

Use `nebartva-mcp-proxy` only as the configured stdio-to-HTTP MCP transport. It
forwards MCP requests with the current agent identity; it does not grant access
or bypass service authorization. The Nebartva daemon and proxy configuration
are operator entrypoints, not agent workarounds for missing or denied grants.
