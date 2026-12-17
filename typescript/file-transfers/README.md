# Nebartva file transfers for TypeScript

TypeScript implementation of `pw.oripoto/file-transfers`, sharing its wire
contract and fixtures with the Go and Python packages. Requires Node 24 or
newer. SHA-256 fields always contain canonical unpadded base64url of the raw
32-byte digest. Hexadecimal and padded encodings are rejected.

## Service integration

Since `2026.11.11.1` the default limits are 64 handles and 8 GiB per session,
256 handles and 32 GiB overall, and the usage text
says that `nebartva-http download` releases the transfer it verified. Since
`2026.11.11` download preparations start at once and run concurrently,
bounded only by the handle and byte limits (`maxActiveProducers` is gone). All
three libraries (Go, Python, TypeScript) behave identically, checked by the shared fixtures. The Python and npm
packages release together at the same calendar version. Since `2026.11.10`:
`grantExpiresAt` may be `null` for a standing grant; the usage resource is
protected by the host's MCP authentication rather than an authority call; tools
validate their own arguments and answer the `invalid_argument` envelope; error
messages are fixed per code; limits must keep per-session values within global
ones; and downloads are served as `application/octet-stream`.

Import `TransferStore` from `@oripoto/nebartva-file-transfers` and the Hono/MCP
registrars from `@oripoto/nebartva-file-transfers/adapters`. Create one store
per service using a private directory owned by the process UID. One process
owns that directory; the library rejects concurrent owners, insecure paths
and symlinks. Configure the exact public HTTPS origin and explicit limits.

Register every domain operation with its ID, upload/download flags, byte
limit, strict inline `contextSchema` and resolver. Context schemas reject
unknown properties and references. Resolvers return canonical resource
selectors and service-owned authorization requirements. Include account and
resource selectors wherever they affect permission or the provider operation.

Supply an authority adapter that performs one fresh online Nebartva check
per request and returns only the verified agent, session fingerprint and
current grant expiry. HTTP authorization must verify the observed request
binding, including the body digest the agent signed. Unknown
transfers still require identity authentication. Metadata, registration and
assignment alone do not establish domain permission.

`registerHono` installs the canonical `/mcp/transfers/*` byte routes.
Its hooks preserve the exact ingress path/query and provide the service's
authority request context; it takes no digest hook and never reads the
attestation. A whole-file `PUT .../content` to a known upload is bound to the
SHA-256 reserved by `prepareUpload`, which the agent also signed: authority is
asked before any byte is read, and the streamed bytes are verified before the
file becomes `ready`. Every other `PUT` (chunks, unknown or non-upload IDs) is
at most one 8 MiB chunk; the adapter buffers it and binds the digest of the
bytes received, so mismatched bytes are refused before any effect. Bodies over
8 MiB are refused before authorization. At most `MAX_BUFFERED_UPLOADS` (16)
bodies buffer at once per registration (excess requests get a retryable
`unavailable`), and each must arrive within `UPLOAD_BUFFER_WINDOW_MS` (30 s),
the attestation's own lifetime.
`registerMCP` installs lifecycle tools, extension settings and the usage
resource. Domain tools call the store's download and upload-consumption
methods; the application retains provider credentials and mutation receipts.

The adapter is validated with MCP SDK 1.32.2 initialization. That SDK does
not implement modern `server/discover`; `capabilities()` exports the settings
for a service's modern discovery registry. A modern host must supply and
validate that registry before claiming modern discovery support.

## Effects, storage and streams

Uploading stages bytes; a separate domain tool performs the provider effect.
Consumers report `succeeded`, `before_effect_failure` or `uncertain`.
Exceptions retain the claim because an external effect may have occurred.
Each upload callback receives an `UploadReader.signal` bounded by the earliest
of grant expiry, transfer expiry, five minutes, configured request cancellation,
and service shutdown. Configure `requestSignal` from the trusted HTTP/MCP
transport; never take it from operation arguments. Every `open()` creates an
independent reader. Callback return revokes the signal and closes all readers;
a retained callback reader cannot reopen a persisted uncertain claim.

Domain integrations must observe this signal during staging and call
`reader.admit()` immediately before native effects. It checks the absolute clock
even if the abort timer has not run yet. Call it again **after acquiring queued
locks**, because a
grant can expire while waiting. A known cancellation before mutation admission
may return `before_effect_failure`. Once an effect might have begun, cancellation
or a lost response requires `uncertain` unless the service proves success or
proves no effect. Do not turn post-effect cancellation into a reusable upload.
Callbacks must cooperate with cancellation; JavaScript cannot forcibly stop
arbitrary service code that ignores its signal.

Service-only reconciliation requires fresh authority and proven outcomes;
it never automatically retries provider mutations.

The SQLite engine provides quotas, fixed expiry, chunk receipts, recovery,
digest verification and concurrent download production, limited only by the
handle and byte reservations. Ready upload retries verify disposable copies
without replacing committed state. Completed chunk bytes are removed while
receipts remain. Streams observe the earliest of the grant expiry, transfer
expiry and five-minute admission deadline.

`prepareDownload` resolves to a `preparing` descriptor; the transfer becomes
`ready` or `failed` later, so clients poll `files_transfer_status`
(`nebartva-http download` does). The store calls the producer at most once,
only after it has accepted the preparation. Once the store accepts the source,
it owns the iterable the producer returns: it reads it in the background and
ends it (`return()`) when production finishes, fails or is aborted. Release the
source's resources in the iterable's own cleanup, such as an async generator's
`finally`, and do not close it yourself. Open the provider resource inside that
iterable, not before the call: when `prepareDownload` rejects, preparation was
refused, the producer never runs, and anything opened outside it is the
caller's to close. Producers must observe the abort signal.

Use `nebartva-http` for file bytes. MCP carries descriptors and domain actions.
Never put tokens or request attestations in descriptors, diagnostics or reports.

## Validation

Run from the repository root:

```sh
npm ci --prefix typescript/file-transfers
npm run --prefix typescript/file-transfers typecheck
npm test --prefix typescript/file-transfers
npm run --prefix typescript/file-transfers build
```

These checks cover shared fixtures, storage, Hono streaming and actual MCP SDK
initialization with synthetic authority. Adoption also requires testing the
functioning service through the real gateway and Nebartva, with both local
signing and Ilekun token authentication.

## License

LGPL-3.0-or-later; see [LICENSE](LICENSE) and [COPYING](COPYING).
