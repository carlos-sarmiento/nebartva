# Resource conformance vectors

Language-neutral test vectors for the Nebartva resource packages. Every package runs
every file here with a small harness. The values are synthetic; none is a real
credential or attestation.

## Format

Each file is one JSON document:

```json
{
  "suite": "nebartva.resource-conformance.v1",
  "kind": "authorization-decision",
  "description": "...",
  "defaults": {"now": 1788100000},
  "cases": [
    {
      "name": "allow-expired",
      "description": "optional",
      "requires": ["optional feature names"],
      "input": {},
      "expect": {}
    }
  ]
}
```

`defaults` supplies values shared by every case of the file. A case's
`requires` lists the features it exercises. Every package implements every
feature and runs every case: a skipped case fails the run, and an unknown
feature name is an error. The four packages behave identically, so a vector
never has per-language expectations; a value a language cannot represent
(Go's zero value means unset) is tested with one it can, such as a negative
number.

An expected failure is `{"error": {"status": <HTTP status>, "category":
"<category>"}}` (`status` is omitted where no HTTP response applies). Status
and category are the contract; messages are not. Each package defines its
error categories with their statuses. An error may also
name:

- `reason`: the error value's reason (the authority's, under the reason
  grammar, or a decision-policy rule); `null` means it carries none.
- `body`: the exact default JSON body the error renders to.
- `principal`: the principal a denial carries (see below).

Other expectations:

- `usage_error: true`: a programming error raised before the authority is
  called (Python `ValueError`, TypeScript `TypeError`, Go an error that is not
  a resource error, Rust `internal_error`).
- `construction_error: true` (`grant-table.json`): building the policy fails.
- `policy_failure: true` (`grant-table.json`): the policy fails, which the
  validation handler answers with 503 `validation_unavailable`.

Common input shapes:

- A request is `{method, target, path, headers, body}` with an optional
  `mount_prefix`. `target` is the request target exactly as received (raw path,
  then `?` and the raw query); `path` is the decoded path, including the mount
  prefix when there is one; `mount_prefix` is the prefix the application is
  mounted under, deployment configuration and never client-controlled, absent
  or `/` for an app mounted at the root; `headers` is a list of `[name, value]`
  pairs in received order; `body` is `{"utf8": "..."}` or
  `{"base64url": "..."}` and absent for an empty body. MCP-ness and discovery
  classify on the routing path, `path` with `mount_prefix` removed; the observed
  request always binds `target`.
- An authority answer is `{status, body}` or `{status, body_text}`. With
  `pad_to_bytes`, the harness appends ASCII spaces to the serialized body until
  it is exactly that many bytes.
- `now` is the local clock in Unix seconds.
- In the decision files, `call` selects the entry point: absent or `verify`
  runs `verify` with every option; `authorize` and `authenticate` run the
  direct calls, which take no discovery options. A decision case may carry its
  own `input.request`, which replaces `defaults.request` for that case
  (including its `mount_prefix`); cases without one use the default request.

## Files

| File                           | Kind                      | Checks                                                                                         |
| ------------------------------ | ------------------------- | ---------------------------------------------------------------------------------------------- |
| `observed-request.json`        | `observed-request`        | Attestation extraction and the observed request: raw target, query, header selection, digests  |
| `discovery.json`               | `discovery`               | Grant-free MCP discovery classification, batches, duplicate members, discovery options         |
| `authority-request.json`       | `authority-request`       | Endpoint URL, headers, and exact JSON body sent to the authority                               |
| `authorization-decision.json`  | `authorization-decision`  | `/v1/request-authorize` answer validation and outcome, decision policies, request channel      |
| `authentication-decision.json` | `authentication-decision` | `/v1/request-authenticate` answer validation and outcome                                       |
| `principal.json`               | `principal`               | Verified principal grammar, including the opt-in `session_id`                                  |
| `callback-auth.json`           | `callback-auth`           | Validation-token check for grant callbacks                                                     |
| `validate.json`                | `validate`                | The standard standing-access validation callback: order, limits, and rejection codes           |
| `validation-response.json`     | `validation-response`     | Building validation answers from policy results within the authority's acceptance rules        |
| `grant-table.json`             | `grant-table`             | `grant_table_policy` payload, scope, standing, and finite TTL bounds, through the builder      |
| `revocation.json`              | `revocation`              | Revocation push authentication, size limit, lenient parsing, and hook failure                  |
| `grant-status.json`            | `grant-status`            | `GET /v1/grants/{grant_id}`: request, answer validation, not found                             |
| `config.json`                  | `config`                  | The `nebartva` block, token files                                                      |
| `duration.json`                | `duration`                | duration strings                                                                       |
| `body-digest.json`             | `body-digest`             | Checking streamed bytes against a precomputed, trusted digest (`body_digest_mismatch`)         |
| `render.json`                  | `render`                  | Adapter-rendered denials: JSON and JSON-RPC bodies, statuses, and headers                      |
| `trust-store.json`             | `trust-store`             | The pinned Mozilla roots, and `ca_file` adding to them, through the real transport             |

## Harness contract

- Drive the package's real code paths: build the framework-neutral request
  facts from the vector request and call the core `verify`, `authorize`, or
  `authenticate` with a fake authority transport that records the outgoing
  request and returns `authority_response`. Freeze the clock at `now`.
- Compare JSON values, not bytes; member order is irrelevant.
- An `allow` or `authenticated` expectation lists `agent_id` and the full
  verified fields. A harness compares every field its package exposes and
  always `agent_id`.
- In a callback, a malformed `Authorization` header is `callback_unauthorized`.
- In `validate.json` and `revocation.json`, `input.method` defaults to `POST`;
  the body is `body` (serialized as JSON) or `body_text`, padded with
  `pad_to_bytes` like an authority answer. An error expectation's `category` is
  the response body's `error` member. In `revocation.json`, `"hook": "fail"`
  means the service's revocation hook raises, and in `validate.json`,
  `"policy": "fail"` means the validation policy raises.
- A case-level `options` in `observed-request.json` passes per-call options
  to `observe`: `attestation` (an explicit attestation replacing the header)
  and `reject_other_credentials`. In `authority-request.json`,
  `input.authorizer` holds authorizer options (`default_capability`), and
  `input.options` the per-call options, including `capability` and
  `attestation`.
- In the decision files, an allow expectation's `coverage` is
  `{covered_by, standing, overridden}` or absent.
- In `validate.json`, `grant-table.json`, and `render.json`, a response also
  carries `cache-control: no-store`, which harnesses check.
- In `trust-store.json`, `expect.roots` compares the package's
  `TRUST_ROOTS_VERSION`, the SHA-256 of its `TRUST_ROOTS_PEM` (UTF-8 bytes),
  and its certificate count. `input.fingerprint_sha256` is the SHA-256 of a
  root's DER, trusted when it is in that bundle. `input.connect` starts a
  local TLS server with `defaults.server_certificate` and `server_key`
  (issued by the synthetic `defaults.test_ca`), loads `defaults.config` with
  `authority_url` `https://127.0.0.1:<port>` and, with `ca_file: true`, a
  `ca_file` holding `test_ca`; with `ssl_cert_file: true` it sets
  `SSL_CERT_FILE` to that file. It then calls `grant_status` through the
  package's own default transport and compares the outcome.
- In `body-digest.json`, `input.chunks` are the streamed chunks in order. A
  passing case expects the consumer to receive exactly `expect.body`; a
  mismatch is `body_digest_mismatch`.
- In `config.json`, `files` maps absolute paths to file contents for token
  files; a path not listed does not exist.
- In `principal.json`, `input.include_session_id: true` means the principal
  answers a request that set `include_session_id`; otherwise a `session_id`
  member is invalid. In the decision and authority-request files,
  `options.include_session_id` is the per-call opt-in, and an authority answer
  of 400 with reason `session_id_not_permitted` is refused as
  `session_id_not_permitted` (500) only when the request asked for it. The
  same holds for reason `service_identity_http_only`, the authority's
  refusal of a verified service identity's `include_session_id`: it answers
  403 `service_identity_http_only` with no reason and no grant fields. A 400
  that is not a requested refusal stays 503 `authority_unavailable`.
- `options.include_principal_on_denial` is that per-call opt-in. An error
  expectation's optional `principal` is the principal the denial error must
  carry; without it the error carries none.
- In `config.json`, a `ca_file` path is re-rooted like a token file, and an
  accepted configuration reports `ca_file` as the vector's path.
- In `grant-table.json`, `defaults.table` (or `input.table`) maps a type to
  a grant policy row: `payload` (exact), or `canonicalize` instead of it,
  `title`, `summary`, and the optional `scopes`, `standing`,
  `max_ttl_seconds`, `min_ttl_seconds`, `approval_options`, `canonical_type`,
  and `additional_data`. An absent member takes the package default. The
  `canonicalize` markers are `"none"` (returns no payload), `"agent"`
  (returns `{"agent": <request agent_id>}`, proving it sees the request),
  `"fail"` (raises or returns an error), and
  `{"reject": <code>, "max_ttl_seconds"?}` (returns that rejection).
  `input.standing_access` (`service_id`, `summary`, optional `title`) builds
  `standing_access_policy` instead of a table. The harness runs the policy on
  `input.request` (`type`, `payload`, `requested`) and builds the answer with
  the validation answer builder.
- In `render.json`, the harness runs the package's adapter with the renderer
  `input.renderer` (`{"kind": "json"}` or `{"kind": "jsonrpc", "code"?,
  "http_status"?}`), the request `input.request` (default a `tools/call` with
  `id` 7), per-call `input.options`, and the authority answer, and compares
  the response status, the listed headers, and the JSON body.
- For `validation-response.json`, `input.result` is the policy result in the
  language-neutral form of the specification (`accept` or `reject`) and
  `input.requested` is the request's option.

## Optional features

| Feature                       | Meaning                                                                        |
| ----------------------------- | ------------------------------------------------------------------------------ |
| `authority_transport`         | The package's own HTTPS transport to the authority                             |
| `body_digest_override`        | A precomputed `body_sha256` in the facts, and the streamed-bytes verifier      |
| `ca_file`                     | The `ca_file` configuration key and its PEM checks                             |
| `capability_override`         | A route-selected capability, including target subsets                          |
| `coverage_detail`             | The `response_detail: coverage` opt-in                                         |
| `decision_policy`             | `require_session_scope`, `max_remaining_ttl_seconds`, `refuse_standing`        |
| `default_capability`          | An authorizer-level default capability                                         |
| `discovery_options`           | Extra discovery methods and MCP paths                                          |
| `explicit_attestation`        | A per-call attestation that replaces the header                                |
| `grant_status`                | `Authorizer.grant_status`                                                      |
| `grant_table_policy`          | `grant_table_policy`, including `min_ttl_seconds`                              |
| `other_credentials`           | `reject_other_credentials` (`Authorization`, `Cookie`, `Agent-Session`)        |
| `principal_on_denial`         | The `include_principal_on_denial` opt-in, the denial principal, and refusal    |
| `renderers`                   | The adapters' JSON and JSON-RPC denial renderers                               |
| `request_channel`             | The `include_request_channel` opt-in and `request_channel` validation          |
| `revocation`                  | The revocation callback handler                                                |
| `session_id`                  | The `include_session_id` opt-in, the principal `session_id`, and refusals    |
| `strict_json`                 | Duplicate JSON members in authority answers are rejected                       |
| `token_charset`               | Tokens are limited to visible ASCII                                            |
| `token_files`                 | `service_token_file` and `validation_token_file`                               |
| `trust_roots`                 | The pinned trust roots (`TRUST_ROOTS_PEM`, `TRUST_ROOTS_VERSION`)              |
| `validation_response_builder` | The validation answer builder                                                  |

Every package implements every feature, runs all 546 cases, and fails if any
is skipped. The one exception is the Rust crate built without its `reqwest`
feature: it has no transport, so its three `authority_transport` cases are
skipped in that build only, which its runner asserts.

- Python: `python/resource/tests/test_conformance.py`.
- TypeScript (Node.js and Bun): `typescript/resource/test/conformance.test.ts`.
- Rust: `rust/nebartva-resource/tests/conformance.rs`.
- Go: `go/nebartvaresource/conformance_test.go`.

## Running

Against the Python package (from `python/resource`, with the package
installed):

```sh
python -m unittest discover -s tests -v
```

Against the authority's own wire types:

```sh
go test ./contracts -run Resource
```
