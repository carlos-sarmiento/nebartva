# Security policy

## Supported versions

Only the `main` branch is supported. Fixes land on `main`; there are no
maintained release branches. The resource packages share one release counter
(see [releases](docs/releases.md)), and a fix ships as the next version.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability
reporting on
[github.com/carlos-sarmiento/nebartva](https://github.com/carlos-sarmiento/nebartva/security/advisories/new).
Do not open a public issue for a security problem. Include the affected
component, the version or commit, and the steps or request that reproduce it.

## Scope

Reports are most useful for:

- grant matching: a check allowed by a grant that should not cover it, a
  revoked or expired grant still allowing, or a session grant covering another
  session;
- identity verification: accepting a forged, replayed, wrong-audience, or
  expired agent token, request attestation, relayed attestation, service
  identity attestation, local-session assertion, or approval proof;
- operator UI authentication: reaching `/operator/` or its API without the
  forward-auth proxy's headers, or with a group the configuration does not
  allow;
- fail-closed behavior in the resource SDKs (`python/resource`,
  `typescript/resource`, `rust/nebartva-resource`, `go/nebartvaresource`):
  any authority answer, timeout, or malformed response that lets a request
  through when it should be refused.

## Deployment assumptions

Nebartva's guarantees hold only when it is deployed as documented:

- The operator UI is reachable only through a forward-auth reverse proxy that
  authenticates the human and strips any client-supplied `X-Auth-*` headers
  before setting its own. See
  [Operator UI authentication](README.md#operator-ui-authentication).
- `browser.trusted_proxy_ips` lists exactly the proxy's socket addresses and
  nothing broader. Any peer in that list can assert a human identity.
- The service listener, which serves service bearer-token routes, is never
  exposed publicly. Only resource services and the operator's own tooling reach
  it.
- Configuration and key files are readable only by the user each binary runs
  as. The authority does not check this for its own configuration file: it
  starts whatever the file's mode and follows symlinks, so whoever installs
  that file must protect it.

## Known limitations

- Legacy V1 `Agent-Session` tokens carry no audience and stay valid for up to
  one hour, so any service that receives one can replay it to another service
  until it expires. Prefer request-attestation mode, where every request is
  signed for one destination and one exact request
  ([request attestation](docs/request-attestation.md)).
- Target-subset matching (`allow_target_subset`) treats every top-level array
  in the payload as a set of targets. Opt a capability in only when its arrays
  are allow-lists, where a subset is strictly less access; never for arrays
  whose order or full contents carry meaning.
- Local-session assertions and approval proofs carry no `jti` and can be valid
  for up to 10 minutes. Anyone who can read one can reuse it within that
  window, so protect the request signer's Unix socket by UID and keep the
  assertion out of logs and model context.
- The low-level Go and Rust clients (`client/` and `rust/nebartva-client`)
  accept an authorization answer with `retry: true` like any other allow,
  leaving the caller to handle it. The resource SDKs reject such an answer (an exact
  replay is a 401 `replay_detected`). Services should use a resource SDK
  rather than the low-level clients to enforce authorization.
