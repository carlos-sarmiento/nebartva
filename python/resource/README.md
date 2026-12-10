# nebartva-resource

Nebartva resource-service authorization for Python ASGI services (FastAPI,
Starlette, FastMCP). It authorizes every agent request online against the
Nebartva authority and answers the authority's grant callbacks. It replaces the
vendored `nebartva_resource.py` copies.

This package passes
every vector in [`conformance/resource/`](../../conformance/resource/README.md)
and implements every optional feature.

Runtime dependencies: HTTPX, Pydantic v2, and AnyIO (already installed with
HTTPX). Python 3.11 or later. FastAPI is needed only for
`nebartva_resource.fastapi`.

## Install

The package is not yet published to a public registry. Build it from this
repository (see Development) and pin the exact version you built.

```sh
uv pip install ./python/resource
```

The four resource packages (Python, npm, Rust, Go) behave identically and
share one version, held in [`RESOURCE_VERSION`](../../RESOURCE_VERSION) and
released together. It is a release counter, not semver, so pin the exact
version.

## Configuration

The `nebartva` block:

```yaml
nebartva:
  authority_url: https://nebartva.example.test
  service_id: example
  service_token_file: /run/secrets/nebartva-service      # or service_token
  validation_token_file: /run/secrets/nebartva-validation # or validation_token
  timeout: 5s                                            # above 0s, at most 30s
```

```python
from nebartva_resource import ResourceConfig, load_config

config = load_config(document["nebartva"])  # raises ConfigError


class ServiceConfig(BaseModel):  # or embed the model
    nebartva: ResourceConfig
```

Unknown keys (including the retired `timeout_seconds`) are errors. Each token
is 32 to 4096 visible ASCII characters, inline or from a regular, non-empty
file at an absolute path (one trailing LF or CRLF removed). Tokens never
appear in `str`, `repr`, dumps, or validation errors. `config.timeout` is a
`timedelta`; it serializes back to a duration string. `NebartvaConfig` is an
alias of `ResourceConfig`.

## ASGI middleware and callbacks

```python
from nebartva_resource import Authorizer, Capability, standing_access_policy
from nebartva_resource.asgi import NebartvaMiddleware, Route, callback_app

authorizer = Authorizer(config)
callbacks = callback_app(config, standing_access_policy(config.service_id, "Use Example."))


def resolve(facts, call):
    """Per-request capability; `call` is the strictly parsed JSON-RPC call."""
    if call is not None and call.tool_name == "restart":
        return Route(
            capability=Capability("example.restart", {"container": call.arguments["name"]})
        )
    return None  # default: example.access, MCP discovery is grant-free


app = NebartvaMiddleware(
    app,
    authorizer,
    resolver=resolve,
    callbacks=callbacks,  # serves /.well-known/nebartva/{validate,revocations}
    public_paths={"/healthz"},
)
```

Inside the application, `request.state.nebartva` (or
`nebartva_resource.asgi.verified(scope)`) is the `Verified` result: an
`Authorization` (principal, grant ID, scope, expiry, capability, optional
request channel and coverage) or, for discovery, an `Authentication`
(principal, expiry). Identity is only ever `result.principal`.

The middleware refuses a missing attestation before reading the body, buffers
the body up to `body_limit` (default 2 MiB, at most 16 MiB; 413 above), and
replays it to the application. Refusals are rendered by `json_renderer`
(`{"error": "<category>"}`, plus `service`, `type`, `payload`, and `reason`
on a 403) or `jsonrpc_renderer(code=..., http_status=...)` for MCP clients (a
notification gets the JSON body). `reject_other_credentials=True` refuses an
`Authorization`, `Cookie`, or `Agent-Session` header alongside the
attestation. An unexpected failure answers 500 `internal_error`. WebSockets on
protected paths are closed. Mounted under a prefix (Starlette `Mount`, an
`root_path` in the scope) the middleware classifies MCP-ness and discovery on
the routed path, so a mounted `/ops/mcp` is the MCP path; `RequestFacts.from_asgi`
reads `scope["root_path"]` and the attestation still binds the received target.
`public_paths` and the two callback paths keep matching the full received path.

`validation_app`, `revocation_app`, and `callback_app` can also be mounted
directly.

## FastAPI dependency

```python
from fastapi import Depends
from nebartva_resource.fastapi import (
    NebartvaHTTPException,
    nebartva_dependency,
    resource_error_handler,
)

app.add_exception_handler(NebartvaHTTPException, resource_error_handler)
restart = nebartva_dependency(
    authorizer, capability=Capability("example.restart", {"resource": "example"})
)


@app.post("/restart")
async def do_restart(result: Verified = Depends(restart)): ...
```

`capability` may also be a (sync or async) function of the facts and the
parsed JSON-RPC call. Use the middleware or the dependency for a request,
never both: an attestation is single-use.

## Core API

Framework-agnostic and usable from any server:

| Name                                                   | Purpose                                                                         |
| ------------------------------------------------------ | ------------------------------------------------------------------------------- |
| `RequestFacts(method, target, path, headers, body)`    | What was received; `RequestFacts.from_asgi(scope, body)`; `routing_path`        |
| `observe(facts)`                                       | The attestation and the `ObservedRequest` binding (pure)                        |
| `is_discovery(method, path, body, options)`            | Grant-free MCP discovery classification (pure)                                  |
| `parse_jsonrpc(body)`                                  | One strictly parsed JSON-RPC call (`tool_name`, `arguments`) or `None`          |
| `Authorizer(config).verify(facts, ...)`                | Observe, classify, ask the authority, validate, apply the policy                |
| `Authorizer.authorize` / `.authenticate`               | Force a grant check or identity only                                            |
| `Authorizer.grant_status(grant_id)`                    | `GET /v1/grants/{grant_id}` as a `GrantStatus`                                  |
| `check_callback(config, headers)`                      | Constant-time validation-token check                                            |
| `handle_validation` / `validation_handler`             | The validation callback, with a policy and the strict answer builder            |
| `handle_revocation` / `revocation_handler`             | The revocation callback, with an optional hook                                  |
| `standing_access_policy`, `grant_table_policy`         | Built-in validation policies                                                    |
| `build_validation_answer(requested, result)`           | Refuses (500) any answer the authority would reject                             |
| `verified_chunks(source, digest)`, `DigestVerifier`    | Check streamed bytes against a trusted digest (`body_digest_mismatch`, 400)     |
| `load_config`, `parse_duration`                        | `nebartva` block and durations                                             |

`verify` options: `capability` (an explicit capability always authorizes, even
for a discovery-shaped body), `policy` (`DecisionPolicy(require_session_scope,
max_remaining_ttl_seconds, refuse_standing)`), `discovery` (`auto`,
`authenticate`, `authorize`), `discovery_options`
(`DiscoveryOptions.build(paths=..., extra_methods=..., get_is_discovery=...)`),
`include_request_channel`, `response_detail="coverage"`, and
`include_session_id`, `attestation` (an explicit attestation instead of the
header, for one attestation per needed grant), and `reject_other_credentials`.
`Authorizer(config, default_capability=...)` replaces `<service_id>.access` as
the capability of calls that name none, without disabling discovery.
`include_session_id` (also on `authorize`, `authenticate`,
`Route`, and `nebartva_dependency`) adds the raw session ID to
`result.principal.session_id`, the inbound session for a relayed attestation.
The authority honours it only for a service whose registration sets
`expose_session_id`; otherwise the call fails with 500
`session_id_not_permitted`. A verified service identity is refused even
there, with 403 `service_identity_http_only`: its session ID is synthetic
and never disclosed, and a service identity calls the service's HTTP API.
Without it `session_id` is `None`, and a principal that carries one
anyway is refused. `include_principal_on_denial` (same places)
returns the verified principal of a denial as the 403's
`ResourceError.principal`, for a relay whose registration permits it (else 500
`principal_on_denial_not_permitted`); `body()` never includes it. The
configuration block accepts `ca_file`, a PEM bundle added to the pinned
Mozilla roots of the authority transport (`config.ca_pem`; the roots are
`TRUST_ROOTS_PEM` at `TRUST_ROOTS_VERSION`, and neither certifi nor the
platform store is used), and `GrantPolicy` takes
`min_ttl_seconds`, answered with `ttl_out_of_range`. `Capability` takes
`allow_target_subset` and `allow_field_subset`. A streaming route that already
trusts a digest passes `body_sha256=` instead of the body, then reads the stream
through `verified_chunks(source, digest)` (or a `DigestVerifier`), which
withholds the final chunk and raises `body_digest_mismatch` on a mismatch; stage
the bytes and commit only after a clean end. Nothing is read out of the
attestation; a route without a trusted digest buffers its bounded body instead.

Validation policies are plain (sync or async) callables from a
`ValidationRequest` to `Accept(...)` or `Reject(code, max_ttl_seconds)`, so
they can consult live state. `standing_access_policy` accepts only
`<service_id>.access` with `{"resource": <service_id>}` as a standing agent
grant; other types or payloads get `capability_invalid`, session requests
`scope_unsupported`, and finite agent requests `request_invalid`. A malformed
callback body (not exactly the five members, a bad agent ID, an empty
fingerprint, an invalid requested option) is rejected with `request_invalid`
before any policy runs, so every refusal carries a code.
`GrantPolicy` entries for `grant_table_policy` name the payload (exact, or a
canonicalizer that receives the payload and optionally the request, may be
async, returns `None` for `capability_invalid`, and fails the callback with
503 when it raises), title and summary (static or derived), accepted `scopes`
(default both), `standing`, `max_ttl_seconds` (absent: no finite grants),
`min_ttl_seconds`, approval-option presets, `canonical_type`, and
`additional_data`. An invalid row, preset, or table raises `ValueError` when
it is built.

## Errors

A replayed attestation (the authority repeating its recorded answer) is 401
`replay_detected`, never 503.

A service identity (`service.<service_id>`) on an MCP path
(`DiscoveryOptions.paths`, default `/mcp` and `/mcp/`) is 403
`service_identity_http_only`: MCP is for agents. `is_service_identity_id`
tells the two apart.

`ResourceError` carries `status` and `category` (the contract), plus `reason`,
`capability`, `service_id`, and `refused_by` on a 403. A decision-policy
refusal sets both `reason` and `refused_by` to `session_scope_required`,
`remaining_ttl_exceeded`, or `standing_refused`. Categories:
`attestation_required` and `headers_invalid` (401), `identity_invalid` (401),
`grant_required` (403), `authority_unavailable` (503), `request_too_large`
(413), `request_incomplete` (400), `request_invalid` (400, a binding the
authority would refuse: method, target, header length, digest),
`callback_unauthorized` (401), `revocation_invalid` (400),
`revocation_too_large` (413), `validation_response_invalid` (500),
`grant_not_found` (404), and `config_invalid` (`ConfigError`, at startup).
The callback handlers also answer 405 `method_not_allowed` for a method other
than `POST`, 503 `validation_unavailable` when a validation policy raises, and
503 `revocation_unavailable` when the revocation hook fails. Streamed bodies
checked against a digest fail with `body_digest_mismatch` (400).
Errors never contain tokens, attestations, bodies, or authority answers.

## Migrating from the vendored helper

| Vendored `nebartva_resource.py`              | Package                                                                     |
| -------------------------------------------- | --------------------------------------------------------------------------- |
| `NebartvaConfig(**block)`                    | `load_config(block)` or the `ResourceConfig` model (alias kept)             |
| `config.timeout` (float seconds)             | `config.timeout` (`timedelta`), `config.timeout_seconds`                    |
| `await authorize(config, scope, body)`       | `await Authorizer(config).verify(RequestFacts.from_asgi(scope, body))`      |
| returned agent string                        | `result.agent_id` / `result.principal`                                      |
| `AuthorizationError(status, message)`        | `ResourceError(status, category)`                                           |
| `is_mcp_discovery(scope, body)`              | `is_discovery(method, path, body, options)`                                 |
| `validate(config, scope, value, summary)`    | `handle_validation(config, standing_access_policy(...), ...)` or the apps   |
| `allow_agent_fallback: true`                 | Not sent; session asks already fall back to agent grants                    |
| decoding the attestation for identity        | Not offered; use the verified principal                                     |

## Development

From `python/resource`:

```sh
uv venv && uv pip install -e . --group dev
ruff check . && ruff format --check . && mypy
python -m unittest discover -s tests -v
```

`tests/test_conformance.py` runs the shared vectors with an in-process HTTPX
transport in place of the authority; it validates request construction and
answer handling, not a live authority.
