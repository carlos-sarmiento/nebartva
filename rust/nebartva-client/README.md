# nebartva-client

`nebartva-client` is the fail-closed Rust client for Nebartva's local request
signer. It reads the managed local assertion and socket coordinate, sends the
exact method, path/query, selected headers, and complete body bytes, and returns
a short-lived value suitable only for the `Nebartva-Request` header.
`Request.service_id` is the exact Nebartva registry ID, serialized as
`service_id`; there is no signer alias registration. Deploy a signer that
accepts this field before upgrading the client.

Resource clients can register an exact service origin and call
`attach_http_request` with an absolute `http::Request`. The helper rejects an
unregistered service ID or different origin, constructs the observed request binding
from the same method, path/query, selected headers, and body bytes, requests the
attestation, and attaches it only after the signer succeeds. The surrounding
HTTP client must also reject redirects so the signed destination cannot change
after attachment.

Resource brokers can build a strict `RequestBinding` from the request they
actually received, construct an `AuthorizationRequest` without duplicating
private wire fields, serialize it for `/v1/request-authorize`, and parse the
authority response with `AuthorizationResponse::from_json`. Build the
capability with `Capability::session`, which asks whether the verified session
is covered by a session grant or by the agent's grant; an omitted scope decodes
as `Scope::Session`. `AuthorizationRequest::with_coverage_detail` opts into the
`covered_by`, `standing`, and `overridden` response fields, which stay `None`
otherwise. Send it only to an authority that supports `response_detail`. These
helpers
validate protocol versions, request digests, bounds, and unknown fields while
keeping assertion- and attestation-bearing values out of `Debug` output.

Services that enforce long-lived grants can build the path for the service
grant status endpoint with `grant_status_path`, parse the authority's answer
with `GrantStatus::from_json` (which rejects a body for any other grant,
missing or unknown fields, and an active-but-revoked answer), and decide with
the fail-closed `GrantStatus::is_active_at`. Revocation pushes parse with
`RevocationNotification::from_json`, and `callback_authorized` checks the
callback bearer credential in constant time. Requests stay with the caller's
HTTP client, which must authenticate with the service token and reject
redirects.

The crate intentionally does not implement `Debug` for assertion- or
attestation-bearing values. Errors are stable categories and never contain
credentials, request bodies, socket responses, or filesystem paths.

The crate is published on crates.io as `nebartva-client`:

```toml
[dependencies]
nebartva-client = "=0.3.0"
```

## License

LGPL-3.0-or-later; see [LICENSE](LICENSE) and [COPYING](COPYING).
