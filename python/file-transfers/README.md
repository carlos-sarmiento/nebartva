# Nebartva file transfers for Python

Python package for `pw.oripoto/file-transfers`, maintained alongside
Go and TypeScript in Nebartva. Versions use CalVer. The core package uses only
the standard library. Install framework integrations with the `adapters` extra:

```sh
uv pip install 'nebartva-file-transfers[adapters]==2026.12.17'
```

Since `2026.11.11.1` the default limits are 64 handles and 8 GiB per session,
256 handles and 32 GiB overall, and the usage text
says that `nebartva-http download` releases the transfer it verified. Since
`2026.11.11` download preparations start at once and run concurrently,
bounded only by the handle and byte limits (`max_active_producers` is gone). All
three libraries (Go, Python, TypeScript) behave identically, checked by the shared fixtures. The Python and npm
packages release together at the same calendar version. Since `2026.11.10`:
`prepare_download` returns `preparing` and reads the source on a background
thread (poll status, or let `nebartva-http download` wait);
`Access.grant_deadline` may be `None` for a standing grant; context schemas must
not contain reference or identifier keywords anywhere; limits must keep
per-session values within global ones; error messages are fixed per code; and
downloads are served as `application/octet-stream`.

The strict contract validators, SQLite staging engine and framework adapters
share canonical SHA-256 rules: raw 32-byte hashes encoded as unpadded base64url.
Alternate encodings and noncanonical trailing bits are rejected. Descriptor
URLs must match the configured HTTPS origin and transfer ID. Metadata never
proves authority.

## Framework integration

Create a service-specific `Store` with its existing Nebartva HTTP authority
adapter. The hook receives the exact observed `Request` and stored `Binding`,
or `None` for an unknown ID. It must make exactly one fresh online authorization
or identity-only authentication call and return the verified `Access`. It never
implements signature verification or caches an allow. An unknown transfer still
requires authentication before a not-found response.

Create `FileTransfersExtension` with the store, explicit `Operation` registry
and MCP authorization hook. Every operation provides its upload/download flags,
domain size limit, strict inline JSON `context_schema` and context resolver.
Schemas require an object with `additionalProperties: false`; reference and
identifier keywords are rejected so embedding preserves their meaning. The
resolver returns canonical context and service-owned grant requirements.
The library rejects unknown operations and unsafe integer selectors.

Pass that extension to `MCPServer(extensions=[extension])`. Register byte routes
using `register_fastapi(app, extension)` (or `register_starlette`). The
adapter takes no digest hook and never reads the attestation: see
[Upload body binding](#upload-body-binding).
Configure the application's lifespan before registration so the adapter can
compose it with the 60-second cleanup loop.

### Upload body binding

Nebartva compares the body digest the agent signed with the observed request
binding the service submits. The adapter supplies that digest without reading
the attestation:

- A whole-file `PUT .../content` to a known upload is bound to the SHA-256
  reserved by `files_prepare_upload`, which the agent also signed. The
  authority is asked before any byte is read, and the streamed bytes are
  verified against that digest before the file becomes `ready`.
- Every other `PUT` (chunks, and unknown or non-upload IDs) is at most one
  8 MiB chunk. The adapter buffers it and submits the digest of the bytes it
  received, so mismatched bytes are refused by the authority before any
  effect. Bodies over 8 MiB are refused before authorization. At most
  `MAX_BUFFERED_UPLOADS` (16) bodies buffer at once per registration; excess
  requests get a retryable `unavailable`. A body must arrive within
  `UPLOAD_BUFFER_WINDOW_SECONDS` (30), the attestation's own lifetime.

Wrap the MCP HTTP application in `CapabilityPreservingASGI` before mounting it.
The installed MCP2 SDK retains extension settings in modern `server/discover`
but drops them from legacy `initialize` serialization. The wrapper restores
those settings on bounded initialization responses without rewriting incoming
signed bytes, adding JSON-RPC methods or forking the SDK. Keep the service's
existing authentication middleware around the MCP application; it also protects
static skill resources. The wrapper also supplies strict conditional upload
input schemas in `tools/list`, binding each operation to its own context schema.
It buffers at most 256 KiB for initialization and 8 MiB for tool listings. The
extension itself authorizes each lifecycle call.

This adapter targets **MCP 2.0.0**, used by some hosts. MCP1 hosts require
a separate integration; importing this adapter does not silently downgrade
capability discovery. No existing service is upgraded by installing the library.

Domain tools use `extension.prepare_download` and `extension.consume_upload`.
They retain provider credentials, resource authorization and mutation receipts.

`prepare_download` returns a `preparing` descriptor, even for in-memory bytes.
A background thread then copies `source`, and the transfer becomes `ready` or
`failed`; clients poll `files_transfer_status` (`nebartva-http download` does).
Once `prepare_download` accepts a source, the store owns it and closes it when
production ends. Do not close it yourself: a `with` block or `finally` around
the call closes it under the producer and fails the transfer `unavailable`.
Close the source only when `prepare_download` raises, because then preparation
was refused and the store never took it:

```python
source = path.open("rb")
try:
    descriptor = await extension.prepare_download(..., source=source)
except BaseException:
    source.close()  # Refused before the store took the source.
    raise
```

Keep whatever backs the source alive until the store closes it. An open file
handle keeps its bytes after the path is unlinked, but a temporary directory,
HTTP response or connection torn down after the call ends the read early.

The consumer receives a callback-scoped `UploadSource`, never a raw file
handle. Its reads and seeks enforce the earliest of five minutes, grant expiry
and transfer expiry. `fileno()` is unavailable. The reader closes when the
callback returns or raises, including uncertain outcomes. Do not retain it or
spawn detached work that uses it. MCP cancellation invalidates admission even
when a synchronous worker is still unwinding.

Call `source.admit()` after acquiring any queue, lock or connection and
immediately before the first provider effect. Admission must precede the entire
native request body, including operation headers or attributes. Copying staged
bytes does not extend the lease or authorize a later effect. A callback must
cooperate with cancellation and must not start effects after failed admission.
If an effect has started, keep its durable native receipt: expiry or cancellation
cannot prove that the provider did nothing. Record confirmed completion even if
the lease expires while awaiting its response; retain uncertain claims.

Consumer outcomes are exactly `succeeded`, `before_effect_failure` or
`uncertain`. Exceptions retain claims because a provider effect may have occurred.
Service-only `reconcile_upload` accepts proven success or proven pre-effect
failure after fresh authorization and owner/operation/context checks. It is
never exposed as a general MCP tool. Proven pre-effect failure restores ready
only when staged bytes still match the verified size/hash; missing or damaged
bytes become failed. The service supplies proof from its existing mutation
ledger; the transport does not retry provider effects.

## Storage and streams

Use a service-specific directory owned by the current UID with mode 0700.
Existing insecure directories, symlinks and insecure metadata files are rejected
without changing their permissions. Metadata and bytes use mode 0600. An OS
process lock prevents a second worker from recovering active work. Do not open
one service store separately in multiple application workers.

`Store.close()` immediately revokes new work and active lease admission. If an
upload receiver, download sender/producer or consumer is active, it raises
`transfer_in_use` and retains the database and exclusive ownership lock. Drain
cooperative streams and callbacks, including native provider outcome
finalization, then retry close. Never ignore this error or
open a replacement store while callbacks remain live. The synchronous method
cannot safely wait for callbacks that need the caller's event loop. A provider
that already acted can still finalize its confirmed outcome during draining;
reconciliation is refused until the original callback and finalization end.

Async hosts should `await extension.aclose(timeout=10)` during shutdown. It
revokes admissions immediately and retries close while leaving the event loop
free for callback completion. Its finite timeout raises `transfer_in_use` and
retains database ownership if callbacks fail to drain; it never force-closes
the store. Always release native service resources in a `finally` block and
surface a drain failure. The extension does not own provider clients.

The engine handles whole/chunk uploads, digest verification, quota reservations,
fixed expiry, restart recovery and claims. Download preparations run
concurrently, each on its own producer thread, limited only by the handle and
byte reservations. Files and their directory are synced before ready state.
Ready upload retries verify and discard their private copy, retaining committed
state across a crash; an active retry blocks consumption. Completed chunk bytes
are removed while receipt hashes remain for exact retries.

FastAPI bridges use bounded streaming and apply the admitted deadline to blocking
ASGI reads/writes: the earliest of five minutes, current grant expiry and transfer
expiry. No whole file is buffered in memory. Domain download producers must
supply a bounded, cancellation-aware source; a generic blocking `BinaryIO.read`
cannot be forcibly interrupted on the producer thread.

## Validation and system testing

Run from the repository root:

```sh
PYTHONPATH=python/file-transfers/src python -m unittest discover \
  -s python/file-transfers/tests -v
PYTHONPATH=python/file-transfers/src python -m \
  nebartva_file_transfers.conformance contracts/file-transfers
```

These checks validate shared fixtures, filesystem/SQLite behavior, FastAPI
streaming and actual MCP2 SDK discovery/initialization/lifecycle behavior with
synthetic authority answers. Local TCP disconnect validation additionally covers
stateless MCP2 modern JSON requests through Uvicorn, proving that a disconnected
client cannot start a queued synthetic provider effect. Stateful per-message
cancellation attribution has been reviewed in the SDK source but has not been
exercised as a live session workflow. These checks do **not** test the functioning
service with real authentication. Adoption requires real gateway, application,
Nebartva and both local-signer and Ilekun-token client flows before it can be
called complete.

## License

LGPL-3.0-or-later; see [LICENSE](LICENSE) and [COPYING](COPYING).
