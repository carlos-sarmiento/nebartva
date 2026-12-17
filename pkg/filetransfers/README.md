# File-transfer library for Go

Implements the shared `pw.oripoto/file-transfers` transport as its own nested Go
module, `github.com/carlos-sarmiento/nebartva/pkg/filetransfers`, independent of the
Nebartva root module. It releases with the Python and npm packages at the same
calendar version, tagged `pkg/filetransfers/v0.YYYYMMDD.N` (2026.11.11 is
`v0.20261111.0`, 2026.11.11.1 is `v0.20261111.1`). `RequestBinding`
mirrors the root module's `client.RequestBinding` field for field, so a service
converts with `client.RequestBinding(binding)`. The normative contract is the schemas and fixtures in
[`contracts/file-transfers`](../../contracts/file-transfers). The service remains responsible for
operation/context validation, Nebartva capabilities, provider credentials and
provider effects.

All three libraries (Go, Python, TypeScript) behave identically, checked by the
shared fixtures. Changes for parity:
`Registration.ReconcileUpload`; the companion usage resource through the
optional `ResourceRegistrar` (both SDK adapters implement it); context schemas
must be self-contained (no `$ref` or identifier keywords) and contexts are
validated against them; an operation limit above the store's is capped rather
than refused; error messages are fixed per code; download preparations run
concurrently, bounded only by the handle and byte limits
(`StoreLimits.Producers` is gone); an expired owned transfer is
`transfer_expired` for status and release; and the chunk routes accept any
non-empty upload.

## Service integration

Open one `Store` per service using `NewStore`. Its staging directory must be
private, owned by the service UID and free of symlinks. SQLite and file staging
persist reservations, verified chunks, claims and terminal tombstones. A second
process cannot open the same staging directory. Always close the store during
shutdown.

Use `Registration` to define the operation registry, MCP authority callback and
read-only/read-write policy. Each operation supplies a strict context schema
and resolver that validates and canonicalizes selectors into an
`OperationBinding`. The resolver does not authorize: `Authorize` must obtain a
fresh Nebartva answer for every request. `Register` supplies lifecycle tools and
capabilities to a framework's `Registrar` implementation. Domain downloads use
`PrepareDownload`; domain mutations use `ConsumeUpload`.

`PrepareDownload` returns a `preparing` descriptor; the transfer becomes
`ready` or `failed` later, so clients poll `files_transfer_status`
(`nebartva-http download` does). The store calls the `DownloadProducer` at most
once, on its own goroutine, only after it has accepted the preparation. Once
the store accepts the source, it owns the `io.ReadCloser` the producer returns
and closes it when production ends, even when the producer returns it with an
error. Do not close that reader yourself. Open the provider resource inside the
producer, not before the call: when `PrepareDownload` returns an error,
preparation was refused, the producer never runs, and anything opened outside
it is the caller's to close. The producer must honor its context.

Mount `HTTPHandler` at `/mcp/transfers/`. Its `HTTPAuthorizer` must submit the
provided attestation, observed request binding and canonical capability to the
existing service authority client exactly once, requesting the verified
principal. For an unknown transfer, its nil requirement requests identity-only
authentication before returning not-found. The library never reads the
attestation; it neither verifies a signature nor derives a caller identity
locally.

The binding's `BodySHA256` is service-observed. A whole-file `PUT .../content`
to a known upload is bound to the SHA-256 reserved by `files_prepare_upload`,
which the agent also signed: the authority is asked before any byte is read,
and `Store.Receive` verifies the streamed bytes before the file becomes
`ready`. Every other `PUT` (chunks, unknown or non-upload IDs) is at most one
8 MiB chunk; the handler buffers it and binds the digest of the bytes
received, so mismatched bytes are refused by the authority before any effect.
Bodies over 8 MiB are refused before authorization. At most
`MaxBufferedUploads` (16) bodies buffer at once per `Store` (excess requests
get a retryable `unavailable`), and each must arrive within
`UploadBufferWindow` (30 s), the attestation's own lifetime.

Content-Type policy belongs to the MCP resource service. The shared handler
passes the observed header unchanged to `HTTPAuthorizer` for request binding;
it does not require a particular media type or compare it with the reservation.
Services can reject headers in their HTTP wrapper or authorization callback.
Missing headers are omitted from the Go observed binding; signing inputs use
an empty `content_type` for an absent header. Duplicate header values, or a
value containing a comma, are invalid because they cannot be represented by
the single-value signed binding.
The stock file client defaults to `application/octet-stream`.

An `Access` is trusted service input. Construct it only from the authority's
verified agent/session and current grant deadline. Never accept it, a capability
or an `OperationBinding` from MCP arguments. A zero Go grant deadline represents
an approved standing grant; transfer expiry and the admitted five-minute stream
limit still apply.

Consumption returns `ConsumeSucceeded`, `ConsumeBeforeEffectFailure` or
`ConsumeUncertain`. Panics, unknown outcomes and uncertain external effects
retain the claim. Only the service's reconciliation path may resolve that
claim. File retries never repeat a provider mutation automatically.

## Client integration

`Transport` shares immutable upload snapshots, independently signed chunks,
verified downloads and atomic destination publication. Supply a trusted origin,
service alias and `RequestSigner`; resource URLs from descriptors cannot select
a destination origin. `IlekunSigner` implements gateway discovery and signing in
both supported MCP protocol eras, reading its bearer only from an owned regular
mode-0600 credential file. Copied HTTP clients have redirects and cookie jars
disabled.

The common executable retains raw signed HTTP mode and adds:

```sh
nebartva-http upload --metadata transfer.json --file source \
  --auth local --service service-id --origin https://resource.example
nebartva-http download --metadata transfer.json --file destination \
  --auth ilekun --server assigned-alias \
  --ilekun-url https://ilekun.example/mcp \
  --ilekun-token-file /private/ilekun-token
```

Local deployments configure the signer to mint 30-second attestations. Ilekun
mode learns the resource origin/audience from its assigned-service discovery,
then checks the descriptor against it. Token/auth failures never switch modes.
After a fully received, verified and published download the command calls
`files_release_transfer` (through the resource's MCP endpoint in local mode, or
the alias-prefixed tool through Ilekun) and reports `"released"`; `--keep`
skips it. A release failure is one stderr line, never a failed download, and
the TTL still cleans up. Library callers get the same step by setting
`Transport.Release` (for example `ResourceReleaser.Release`) and calling
`DownloadFile`. Uploads are left for the consuming domain tool. Interrupted
downloads report a private partial path that may be
passed with `--resume-from`; the full file is verified before publication.
Existing destination files require explicit `--overwrite`.

## Validation and adoption

Run the shared Go fixture, filesystem, TLS and race checks:

```sh
go test -race ./pkg/filetransfers ./cmd/nebartva-http
python3 scripts/check_file_transfer_mutations.py
```

These checks use synthetic fixture identities and authority callbacks. They
validate implementation behavior; they do not establish real-system operation.
Real ingress, Nebartva authentication and provider flows remain rollout gates.

## License

LGPL-3.0-or-later; see [LICENSE](LICENSE) and [COPYING](COPYING).
