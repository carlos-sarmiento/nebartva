# Nebartva resource package for TypeScript

`@oripoto/nebartva-resource` implements the two jobs every Nebartva resource
service performs: it authorizes each
agent request online against the authority, and it answers the authority's
grant callbacks. The core is framework-agnostic; adapters cover Hono (Almanac)
and `node:http`. It runs on Node.js 22.12 or later and on Bun,
uses only `fetch` and `node:crypto`, and has no runtime dependencies.

| Import                              | Contents                                                           |
| ----------------------------------- | ------------------------------------------------------------------ |
| `@oripoto/nebartva-resource`        | Config, `Authorizer`, discovery, callbacks, policies, renderers    |
| `@oripoto/nebartva-resource/hono`   | Hono middleware, body helpers, callback routes (peer `hono` 4)     |
| `@oripoto/nebartva-resource/node`   | `node:http` verification, error sending, callback handler          |
| `@oripoto/nebartva-resource/zod`    | Zod schema for embedding the config block (peer `zod` 4)           |

## Installation

The package is not yet published to a public registry. Build it from this
repository (see Development) and pin the exact version you built.

```sh
npm ci --prefix typescript/resource
npm run --prefix typescript/resource build
npm pack ./typescript/resource
```

## Configuration

`loadConfig` validates the `nebartva` block from the decoded YAML mapping:

```ts
import { Authorizer, loadConfig } from "@oripoto/nebartva-resource";

const config = loadConfig(yaml.nebartva); // throws ResourceError("config_invalid")
const authorizer = new Authorizer(config);
```

Unknown keys (including `timeout_seconds`) are errors; `timeout` is a duration
string (default `5s`, above `0s`, at most `30s`). A token comes from exactly
one of `service_token` and `service_token_file` (likewise for the validation
token). A token file must be an absolute path to a regular, non-empty file; it
is read once at load and one trailing LF or CRLF is removed. Tokens are 32 to
4096 visible ASCII characters. `ResourceConfig` holds the tokens as `Secret`
values that are redacted from `String()`, `JSON.stringify`, and
`util.inspect`; call `.reveal()` only to use one.

Services that validate a larger model with Zod embed
`nebartvaConfigSchema()` from `@oripoto/nebartva-resource/zod`, which outputs
a `ResourceConfig`.

## Authorizing requests

`authorizer.verify(facts, options)` observes the request, classifies it,
calls `/v1/request-authorize` or `/v1/request-authenticate`, validates the
answer strictly, applies the decision policy, and returns `Verified`, or
throws `ResourceError`. It holds no per-request state, never retries, and never
caches an allow.

```ts
const verified = await authorizer.verify(
  {
    method: "POST",
    target: rawTarget, // raw path and query exactly as received
    headers: rawHeaderPairs, // [name, value] pairs, Node rawHeaders, a record, or Headers
    body: bytes, // or bodySha256 (see streaming)
  },
  { capability: { type: "example.restart", payload: { container: "web" } } },
);
verified.kind; // "authorization" | "authentication"
verified.agentId; // always the authority's verified principal
```

Identity comes only from the authority's verified principal. The package
never decodes the attestation; it passes the header to the authority byte for
byte.

`VerifyOptions`:

| Option                     | Effect                                                                                      |
| -------------------------- | ------------------------------------------------------------------------------------------- |
| `capability`               | Route-selected capability (with `allowTargetSubset`, `allowFieldSubset`); always authorized |
| `policy`                   | `requireSessionScope`, `maxRemainingTtlSeconds`, `refuseStanding`; a refusal is 403         |
| `discovery`                | `auto` (default), `authenticate` (identity only), or `authorize` (never discovery)          |
| `discoveryOptions`         | `paths` (replaces `/mcp`, `/mcp/`), `extraMethods`, `getIsDiscovery`                        |
| `includeRequestChannel`    | Ask for `request_channel`; returned as `requestChannel`                                     |
| `responseDetail`           | `"coverage"` returns `coverage: {coveredBy, standing, overridden}`                          |
| `includeSessionId`         | Ask for the raw session ID; returned as `principal.sessionId` (see below)                   |
| `includePrincipalOnDenial` | Ask for the principal on denials; returned as `ResourceError.principal` (see below)         |
| `attestation`              | An explicit attestation instead of the header, for one attestation per needed grant         |
| `rejectOtherCredentials`   | Refuse `Authorization`, `Cookie`, or `Agent-Session` alongside the attestation (401)        |

`includeSessionId` (also accepted by `authenticate`) asks the authority for
the raw session ID, the inbound session for a relayed attestation. The
authority honours it only for a service whose registration sets
`expose_session_id`; otherwise the call fails with 500
`session_id_not_permitted`. A verified service identity is refused even
there, with 403 `service_identity_http_only`: its session ID is synthetic
and never disclosed, and a service identity calls the service's HTTP API.
Without it `principal.sessionId` is absent, and a principal that carries
one anyway is refused.

`includePrincipalOnDenial` returns the verified principal of a denial as the
403's `ResourceError.principal`, for a relay whose registration permits it
(else 500 `principal_on_denial_not_permitted`); `toJSON()` never includes it.
The default transport is `trustTransport(caPem?)`: `node:https` trusting
exactly the pinned Mozilla roots (`TRUST_ROOTS_PEM` at
`TRUST_ROOTS_VERSION`), never Node's bundled roots or the platform store,
plus the `ca_file` bundle when configured; TLS verified, HTTPS only,
redirects returned. It replaces `fetchTransport` and `caTransport`. `GrantPolicy`
takes `minTtlSeconds`, answered with `ttl_out_of_range`.

An `Authorization` carries `principal`, `grantId`, `scope`, `expiresAt`
(`null` for standing), the authorized `capability`, and the opt-in fields.
`authorizer.authorize(facts, options)` never takes the discovery path,
`authorizer.authenticate(facts, options)` checks identity only (it takes
`includeSessionId`, `attestation`, and `rejectOtherCredentials`), and
`authorizer.grantStatus(grantId)` reads `GET /v1/grants/{grant_id}`
(`grant_not_found`, 404, when the authority does not know the grant). The
`Authorizer` constructor accepts
`defaultCapability` for a service whose standard capability is not
`<service_id>.access` (for example `notes.read`); unlike a per-call
capability, it keeps grant-free discovery. `transport` and `now` are
injectable for tests.

A replayed attestation (the authority repeating its recorded answer) is 401
`replay_detected`, never 503.

A service identity (`service.<service_id>`) on an MCP path (`discoveryOptions.paths`,
default `/mcp` and `/mcp/`) is 403 `service_identity_http_only`: MCP is for
agents. `isServiceIdentityId` tells the two apart.

Errors map to HTTP as in the specification's error table. A binding the
authority would refuse (method, raw target, selected header length, digest)
is `request_invalid` (400) before any authority call. `ResourceError`
carries `status`, `category`, the authority's denial `reason` (or the decision
policy's: `session_scope_required`, `standing_refused`,
`remaining_ttl_exceeded`), the `capability`, and the `service`. Its `toJSON()`
is the default body: `{"error": category}`, plus `service`, `type`, `payload`,
and `reason` on a 403 so an agent can request the exact grant.
`jsonRpcErrorRenderer({ code, httpStatus })` renders MCP denials as JSON-RPC
errors (a notification gets the JSON body). An unexpected failure in an
adapter answers 500 `internal_error`. `observe(facts, { attestation,
rejectOtherCredentials })` is the pure observation step.

## Hono

```ts
import { nebartva, nebartvaCallbacks, type NebartvaVariables } from "@oripoto/nebartva-resource/hono";
import { standingAccessPolicy } from "@oripoto/nebartva-resource";

const app = new Hono<{ Variables: NebartvaVariables }>();
app.use("/mcp", nebartva(authorizer, {
  rejectOtherCredentials: true,
  resolve: ({ call }) => (call?.method === "tools/call" ? { capability: capabilityFor(call.params) } : undefined),
}));
app.post("/mcp", (c) => handle(c.get("nebartva").agentId, c.req.raw));
nebartvaCallbacks(app, config, { validation: standingAccessPolicy("example", "Use the example service.") });
```

The middleware buffers the body up to `bodyLimit` (default 2 MiB, at most
16 MiB; 413 above it) and replays it by replacing `c.req.raw`, so the route,
`c.req.json()`, and an MCP transport given `c.req.raw` all see the bytes. On
`@hono/node-server` it uses Node's exact `rawHeaders` and raw request target
from `c.env.incoming`; on Bun it uses the Fetch `Headers` and URL. A Fetch
`Headers` object joins repeated values, so a repeated attestation is still
refused but a repeated `content-type` is not detectable there.

## node:http

```ts
import { nodeCallbacks, sendError, verifyNodeRequest } from "@oripoto/nebartva-resource/node";

const callbacks = nodeCallbacks(config, { validation: grantTablePolicy(table), onRevocation });
createServer(async (req, res) => {
  if (await callbacks(req, res)) return;
  try {
    const { verified, body } = await verifyNodeRequest(authorizer, req, {
      verify: { discoveryOptions: { extraMethods: ["resources/list"] } },
      resolve: ({ call }) => (needsCarlos(call) ? { capability: carlos } : undefined),
    });
    await serve(verified.agentId, req, res, JSON.parse(new TextDecoder().decode(body)));
  } catch (error) {
    sendError(res, error);
  }
});
```

`withNebartva(authorizer, handler, options)` wraps the same flow into a
request listener.

## Streaming bodies without decoding the attestation

The observed request must describe the bytes the service receives, and no
package reads a digest out of the attestation. Two paths cover streamed
uploads:

1. Buffer when the body is bounded. File-transfer `PUT` requests are at most
   one 8 MiB chunk, and `registerHono` from `@oripoto/nebartva-file-transfers`
   buffers each one that has no reserved digest. The digest is computed from
   the received bytes, the buffered bytes are replayed to the transfer store,
   and the store's authority adapter calls
   `authorizer.authorize(facts, { capability })` with
   `facts = honoFacts(c, { bodySha256: binding.body_sha256 })` (or
   `authenticate` for an unknown transfer). The store hashes the bytes it
   consumes again before committing.
2. Precompute when the service already trusts the digest, for example its own
   upload reservation. Pass `precomputedDigest` to the Hono middleware or to
   `verifyNodeRequest`: the request is authorized with that digest before the
   body is read, and the body is replaced by a stream that hashes the bytes as
   the route reads them. The final chunk is withheld and the stream fails
   with `body_digest_mismatch` (400) when the digest differs, so stage the
   bytes and commit only after a clean end. `verifiedChunks` and
   `verifiedStream` expose the same check directly.

A request whose body carries a precomputed digest is never classified as
discovery.

## Grant callbacks

`validationHandler(config, policy)` answers `POST /.well-known/nebartva/validate`
in the specified order: method (405), callback credential (401), body at most
64 KiB (413), strict decode of exactly the five members (a malformed request
answers `rejection_code: "request_invalid"`), the policy, then the answer
builder. The builder refuses (500 `validation_response_invalid`) anything the
authority would reject: lengths, at most 8 approval options, standing or finite
option rules, options repeating the requested option or each other, and
rejection codes with `max_ttl_seconds` only on `ttl_out_of_range`. A policy that
throws answers 503.

Policies return `accept({...})` or `reject(code, maxTtlSeconds?)`:

- `standingAccessPolicy(serviceId, summary, title?)` (a `TypeError` for an
  invalid service ID or empty summary; an empty title selects the default)
  accepts only
  `<service_id>.access` with `{resource: <service_id>}` as standing agent
  access, and rejects with codes: `capability_invalid` for another type or
  payload, `scope_unsupported` for session scope, `request_invalid` for a
  finite request.
- `grantTablePolicy({ [type]: GrantPolicy })` covers per-type tables: an exact
  payload or a canonicalizer of the payload and the request (it may be async,
  return or throw a `ValidationRejection`, or return `undefined` for
  `capability_invalid`; any other failure answers 503), static or derived
  title and summary, accepted `scopes` (default both), `standing`,
  `maxTtlSeconds` (absent: no finite grants; the `finite` flag is gone),
  `minTtlSeconds`, approval option presets, `canonicalType`, and
  `additionalData`. An invalid row, preset, or table throws a `TypeError`
  when it is built.
- Any `(request) => ValidationResult | Promise<ValidationResult>` may consult
  live state.

`revocationHandler(config, onRevocation?)` answers
`POST /.well-known/nebartva/revocations`: method (405), credential (401,
before the body is read), body at most 16 KiB (413), lenient parsing (400
`revocation_invalid`), then the hook; 204 once it returns, 503 when it
throws. `checkCallback(config, headers)` exposes the constant-time credential
check.

## Development

```sh
npm ci
npm run typecheck
npm test          # unit, adapter, and conformance-vector tests on Node
npm run test:bun  # the same suite on Bun
npm run build
```

The conformance runner (`test/conformance.test.ts`) drives the shared vectors
in [`conformance/resource/`](../../conformance/resource/README.md) through the
real code paths with an in-process authority transport. It runs all 540
vectors, including `body-digest.json` against the streamed-body verifier, and a
skipped vector fails the run. These are validation checks with a fake
authority, not tests of a deployed system.

The four resource packages (Python, npm, Rust, Go) behave identically and
share one version, held in [`RESOURCE_VERSION`](../../RESOURCE_VERSION) and
released together. It is a release counter, not semver, so pin the exact
version.
