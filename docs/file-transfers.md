# MCP file-transfer extension

This document defines one upload/download mechanism across MCP services and
agent runtimes.

## Design and decisions

MCP transports metadata and application actions. File bytes travel directly
between the client and resource service over HTTPS, authenticated by an existing
Nebartva request attestation. Local-signer agents obtain that attestation from
their signer; token-authenticated clients obtain the same attestation format
from Ilekun. A shared `nebartva-http` companion implements file handling.
Resource services retain grants, domain validation and effects. This is the
extension `pw.oripoto/file-transfers`, owned in the Nebartva repository. It
uses MCP capability discovery and ordinary MCP tools, with HTTPS for bytes. It
does not require registration or a proposal to MCP.

| Decision                        | Choice                                                                        | Basis                                      |
| ------------------------------- | ----------------------------------------------------------------------------- | ------------------------------------------ |
| Extension identity              | `pw.oripoto/file-transfers`, rolling contract                                 | Private MCP extension                      |
| One agent transfer protocol     | This contract for uploads and downloads across all owned MCPs                 | One mechanism everywhere                   |
| Byte transport                  | Direct HTTPS to the resource service, outside MCP and Ilekun                  | Bytes never cross the MCP gateway          |
| Authentication                  | Existing `Nebartva-Request` attestation; no new credential format             | Existing Nebartva contract                 |
| Token clients                   | Ilekun signs one exact request for its authenticated token principal          | Extends existing issuer/signer behavior    |
| Service upload/download bearers | Remove during each service cutover                                            | One authentication path                    |
| Byte count                      | Reserved in authenticated MCP metadata and enforced by service                | No new attestation field required          |
| Digest                          | Canonical unpadded base64url SHA-256 in every field                           | Existing implementations                   |
| Request lifetime                | 30 seconds; authorization occurs before streaming starts                      | Existing Ilekun lifetime                   |
| Transfer lifetime               | 30 minutes, fixed at creation; no sliding renewal                             | Shared bounded staging lifetime            |
| Chunk size                      | 8 MiB maximum HTTP upload chunk                                               | Bounded memory, retries and admission      |
| Request stream deadline         | 5 minutes or remaining grant/transfer lifetime, whichever is smaller          | Bounded admitted operation                 |
| Service ownership               | Verified agent ID and session fingerprint, plus service authorization context | Prevent cross-session handle reuse         |
| Resume                          | Signed offset/length queries and independently signed upload chunks           | Proven resumable-upload approach           |
| Effect execution                | Separate consuming MCP call with its existing idempotency and revision checks | File upload grants no domain effect        |
| Read-only access                | Download preparation, download status and own-download cleanup only           | Preserve resource read-only boundary       |
| Rollout                         | Change each service contract in place after shared-client validation          | No permanent parallel contract versions    |

A transfer ID is an identifier, never a credential. HTTP requests carry no
service-issued transfer bearer, Ilekun bearer, cookie, or provider credential.

## Scope

This contract covers full-file inputs and outputs: attachments, imports,
exports, document originals and archives. Typed metadata and normal textual
MCP responses remain MCP payloads. Native MCP image blocks used for visual
previews and screenshots remain supported; they are not a file-download API.
A request to save the underlying file uses this transfer contract.

Human browser uploads, native human/service APIs, provider callbacks and Git
protocols retain their own documented authentication. Short-lived
provider fetch URLs are provider callbacks, not agent transfer endpoints.
No new anonymous provider route is introduced by this standard.

## Extension discovery

Advertise the extension under `capabilities.extensions` using its exact private
identifier. The resource capability settings are:

```json
{
  "pw.oripoto/file-transfers": {
    "role": "resource",
    "upload": true,
    "download": true,
    "auth": "nebartva-request",
    "chunkSizeBytes": 8388608,
    "maxFileBytes": 2147483648,
    "tools": {
      "prepareUpload": "files_prepare_upload",
      "status": "files_transfer_status",
      "release": "files_release_transfer"
    }
  }
}
```

`role` is `resource` here. `upload` and `download` reflect the served endpoint's
actual permissions; a read-only endpoint advertises upload false and omits
`prepareUpload` from `tools`. `maxFileBytes` reflects the configured service
limit, not always the default. File tools add
`_meta["pw.oripoto/file-transfers"]` with `kind` equal to `prepare-upload`,
`status`, `release`, `produces-download`, or `consumes-upload`; these are the
exhaustive kinds. Producing tools return `result_transfer`; consuming tools use
`transfer_id`. A tool doing both advertises `kind` as an array of those two
values, in that order. Other kinds are single strings.

Ilekun advertises the gateway form:

```json
{
  "pw.oripoto/file-transfers": {
    "role": "gateway",
    "discoveryTool": "ilekun__file_services",
    "signerTool": "ilekun__sign_http_request"
  }
}
```

`ilekun__file_services` accepts an empty object and returns `services`, an array
of `{server, service_id, origin, access, capabilities}` for enabled, assigned
HTTP Nebartva registrations with transfers enabled in the current profile.
`capabilities` is that upstream's resource settings above with lifecycle tool
names rewritten to their complete Ilekun names. Do not list unassigned servers,
return credentials or imply registration policy is a resource grant. Upstream
outage excludes that service from the usable list and adds its alias to an
`unavailable` array. The call needs token authentication or a verified agent,
not a management/read-all grant. `services` and `unavailable` are sorted by
alias. Reuse existing discovery caches, invalidated by server/assignment/token
changes; never cache across callers or profiles.

For protocol 2026-07-28, discovery is `server/discover`; clients send support in
`_meta["io.modelcontextprotocol/clientCapabilities"].extensions`. For the
initialization-based protocol era, transport the same extension settings in
`initialize` capabilities where the SDK supports them. The shared adapter must
verify preservation in both eras; it may add a transport serialization wrapper
when an SDK drops extension fields, without forking that SDK.

The extension defines no new JSON-RPC methods. Its tools remain normal MCP
tools usable by clients without extension-aware UI. A client that cannot
transport capability settings can still discover tool metadata/schemas and use
the common command. It must never fall back to inline file bytes or weaker
authentication. The feature's identifier has no version suffix; packages and
services roll forward together using shared conformance fixtures.

## Server implementation interface

Shared Go, Python and TypeScript packages expose the same semantic operations:
register the capability, lifecycle tools and HTTP routes; prepare a download;
and claim/consume an upload. Framework adapters translate those calls into the
service's MCP/HTTP stack. The library owns persistent staging, streaming,
chunking, digest validation, ownership, quotas, expiry, cleanup and common
errors. Implementations share schemas and conformance fixtures rather than
copying a reference service's store.

The service supplies only these explicit hooks:

1. Resolve an operation and strict context into canonical authorization context,
   grant requirements and configured domain file limits.
2. Call the existing Nebartva authority adapter for the exact request and
   return its verified principal/session and grant deadline.
3. Produce download bytes and filename/media type through a bounded stream.
4. Consume a verified upload inside its existing domain mutation, reporting
   confirmed success, proven pre-effect failure, or uncertain outcome.

Download sources change hands at preparation. Preparation is asynchronous in
every library: it returns a `preparing` descriptor and the store reads the
source afterwards on its own thread, goroutine or task. Once preparation
accepts a source, the store owns it and closes it when production ends, whether
the transfer becomes `ready` or `failed`, or is released. The caller closes the
source only when preparation is refused: Python `prepare_download` raises, Go
`PrepareDownload` returns an error, TypeScript `prepareDownload` rejects. Go and
TypeScript take a producer that the store calls only after accepting, so open
the provider resource inside it. Python takes an already-open `BinaryIO`: never
close it in a `with` block or `finally` around the call, and keep anything it
depends on, such as a temporary directory or HTTP response, alive until the
store closes it. Closing it early fails the transfer `unavailable`.

The library never chooses grants, accesses provider credentials,
prints a document, publishes an artifact, sends a message, or replaces an
application's mutation ledger. Raw user paths and caller-chosen provider URLs
are never library input. A request-scoped claim is released back to ready only
on proven pre-effect failure, not on a generic exception after an external call.

## MCP surface

Every file-capable service exposes these exact lifecycle tool names. A service
without upload operations omits `files_prepare_upload`.

| Tool                     | Inputs                                                                  | Result and authorization                                                                              |
| ------------------------ | ----------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `files_prepare_upload`   | `operation`, `context`, `filename`, `mime_type`, `size_bytes`, `sha256` | Upload descriptor; check the consuming operation's grant and resource access before reserving storage |
| `files_transfer_status`  | `transfer_id`                                                           | Current descriptor; recheck bound grant and owner/session                                             |
| `files_release_transfer` | `transfer_id`                                                           | `{"released":true}`; recheck bound grant and owner/session; never delete provider content             |

`operation` is an enum in each service schema. `context` is a strict,
service-defined object carrying its account/resource selector. Those fields are
stored immutably after the service canonicalizes them; the client cannot choose
capability names or authorization payloads. Bind a transfer to one operation,
not just a broad product. A service must enumerate its allowed operations and
context fields before implementing its adapter.

Provider read/export tools prepare downloads and return the descriptor under
`result_transfer`. Provider mutation tools consume uploads using `transfer_id`.
The consuming mutation rechecks current grants, owner/session, operation and
context, then applies its existing idempotency and revision checks. A transfer
is staging state, not evidence that the provider effect succeeded.

Release is local cleanup and is allowed for an owned download through a
read-only registration. Such a registration must reject uploads and consumption
of uploads even if the principal separately holds a write grant. If an upload
is claimed by a running or uncertain provider mutation, release returns
`transfer_in_use`; the effect must be reconciled before release or expiry.
Successful consumption deletes upload bytes and leaves a bounded tombstone for
idempotent lifecycle reads. Provider-effect receipts remain in the service's
existing operation ledger.

## Transfer descriptor

All keys below are required except `error`, which is present only for `failed`.
No bearer or signature appears in a descriptor. Additional keys are rejected by
shared descriptor validators; future extensions update this contract in place.

| Field              | Type and meaning                                                                                       |
| ------------------ | ------------------------------------------------------------------------------------------------------ |
| `transfer_id`      | Canonical lowercase UUID                                                                               |
| `service_id`       | Registered Nebartva resource-service audience; not an Ilekun alias                                     |
| `direction`        | `upload` or `download`                                                                                 |
| `status`           | One of the states below                                                                                |
| `filename`         | Plain UTF-8 filename, 1–255 Unicode code points, no controls or path separators; not `.` or `..`       |
| `mime_type`        | Valid media type, no parameters                                                                        |
| `size_bytes`       | Nonnegative safe integer; null for an unfinalized download as specified below                          |
| `sha256`           | Canonical unpadded base64url, 43 ASCII characters; null for an unfinalized download as specified below |
| `expires_at`       | Unix seconds, UTC                                                                                      |
| `url`              | Exact HTTPS content URL, no userinfo, query or fragment                                                |
| `chunk_size_bytes` | Integer 8388608                                                                                        |
| `error`            | `{"code":"...","message":"...","retryable":false}`; sanitized, no credential or provider URL           |

Zero-byte files are valid. Services may reject an empty input for their domain
before preparation; the transport itself must handle an empty file.

Every wire integer must be a JSON safe integer from 0 through 9007199254740991
(2^53 − 1), inclusive, unless a narrower field constraint is stated. Booleans
are not integers. This includes sizes, timestamps, chunk indices and interval
values, ensuring exact interpretation in Go, Python and TypeScript.

Download `size_bytes` and `sha256` may be null in `preparing`, `failed`,
`released` or `expired` when preparation never finalized those values. Ready
downloads and every upload require a known size and digest; no service invents
a digest for a failed or cancelled producer. Once finalized, retain known
metadata in terminal records rather than replacing it with null.

The descriptor URL is exactly
`https://<configured-transfer-origin>/mcp/transfers/<transfer_id>/content`.
The client validates the origin against its configured service/Ilekun
registration, the UUID and route shape before requesting a signature.
A descriptor cannot choose a new origin or supply authentication headers.

### Canonical SHA-256 encoding

Every SHA-256 field uses the raw 32-byte hash encoded as canonical, unpadded
base64url: exactly 43 ASCII characters. This applies to descriptor `sha256`,
preparation input `sha256` and request-attestation `body_sha256`. It matches
existing Nebartva request signatures; no signature-format change is needed.

Validators must decode to exactly 32 bytes and require an identical canonical
encode roundtrip. Reject hexadecimal, padding, the standard base64 `+` and `/`
alphabet, invalid lengths and noncanonical trailing bits. Do not auto-detect
formats or hash an encoded digest string. Shared libraries own this validation
so individual services do not implement their own conversion rules.

The descriptor hashes the entire file. A chunk request hashes only that
chunk's body. Their encoding is identical, but their values generally differ;
completion independently validates the whole-file digest.

Legacy hex metadata is converted only at explicit migration boundaries by
decoding the existing hash bytes and re-encoding them. New extension inputs
accept only canonical unpadded base64url; there is no dual-format fallback.

### State machine

The exhaustive state vocabulary is `reserved`, `receiving`, `preparing`,
`ready`, `claimed`, `consumed`, `released`, `expired`, `failed`.

Uploads start `reserved`. A single receiver changes to `receiving`; after a
verified whole upload it changes to `ready`. Chunked uploads return to
`reserved` after each verified chunk and become `ready` only at completion.
Identical accepted chunk retries succeed; a different body for an existing
chunk is a conflict. Concurrent receivers cannot replace the accepted bytes.

Downloads start `preparing` and become `ready` only when the full staged file,
size and digest are finalized. A preparation failure becomes `failed`.
Preparation always answers `preparing`, even for in-memory bytes, so a client
polls `files_transfer_status` until `ready` (as `nebartva-http download` does)
and never assumes a fresh descriptor is already `ready`.

A consumer atomically changes `ready` to `claimed`, then to `consumed` after a
confirmed successful effect. A definitive pre-effect failure returns the upload
to `ready`. An uncertain effect remains `claimed` pending reconciliation; the
client must not retry the effect automatically. The 30-minute lifetime remains
fixed across every transition.

Explicit release changes an unclaimed transfer to `released`. Passing its TTL
changes any nonterminal staging state to `expired` and deletes bytes once any
active bounded receiver has stopped. Terminal states are `consumed`, `released`,
`expired`, `failed`. Keep terminal records until one hour after expiry, then
remove them. Cleanup runs every 60 seconds and also on admission.

## HTTP surface

All routes require exactly one `Nebartva-Request`. They reject mixed credentials
and never redirect. GET, completion and release requests have an empty body.
The existing attestation binds method, path/query, content type, request-body
digest and optional Idempotency-Key. File size is enforced against the reserved
metadata; Content-Length alone is not trusted or newly signed.

Content-Type acceptance is resource-service policy. Shared transfer handlers
and signers preserve the observed value for authentication and do not impose
a media type or compare it with reserved MIME metadata. Services may reject
the header in their HTTP wrapper or authority callback. An empty signing
`content_type` represents an absent header. The stock client defaults to
`application/octet-stream`; services decide whether that default is suitable.

| Method and path                                     | Behavior                                                                                                              |
| --------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `PUT /mcp/transfers/{id}/content`                   | Whole upload when size is at most 8 MiB; response 200 with current descriptor                                         |
| `PUT /mcp/transfers/{id}/chunks/{index}`            | One 8 MiB chunk except the last; zero-based canonical decimal index; response 200 with current descriptor             |
| `POST /mcp/transfers/{id}/complete`                 | Empty body; assemble numbered chunks and verify whole reserved size/hash before `ready`; response 200 with descriptor |
| `GET /mcp/transfers/{id}/content`                   | Download from offset zero; response 200 with raw bytes                                                                |
| `GET /mcp/transfers/{id}/content?offset=N&length=L` | Download one interval; response 200 with raw bytes of that interval                                                   |

For interval GET, N and L are canonical nonnegative decimal integers, L must be
positive, N must be less than file size and L must not exceed size minus N.
Queries have exactly these two keys in the displayed order. Whole zero-byte
GET has no query. Unknown/duplicate query parameters, encoded separators,
noncanonical indices and Range headers are rejected. Uploads and completion
have no query. Completion and GET use the SHA-256 of the empty body.

Authorization precedes committing upload bytes or disclosing transfer
existence. Resources never read anything from the attestation, including its
body digest. The observed binding's body digest comes from the service:

- A whole-file `PUT .../content` to a known upload uses the SHA-256 reserved by
  `files_prepare_upload`, which the agent also signed. Authorization precedes
  reading any byte.
- Every other `PUT` (chunks, and unknown or non-upload IDs) is at most one
  chunk. Buffer it, bounded at 8 MiB and by the attestation's 30-second
  lifetime, and submit the digest of the bytes received. A body over 8 MiB is
  refused before authorization.

The verified principal in Nebartva's response is the caller. Then hash the
actual stream and compare with the approved digest before committing the
chunk/file.
Mismatch, interruption or stream deadline deletes its private partial file.
Previously verified chunks survive a failed later chunk for retry until TTL.
Never advance transfer state on an unverified body.

Every request uses a fresh attestation and current grant check. A 30-second
attestation must be valid when the service admits the request; it is not a
30-second limit on an already admitted stream. Bound that stream by the earlier
of five minutes, grant expiry and transfer expiry. Recheck on each subsequent
chunk, completion, read and consuming operation. Revocation may not interrupt
an already admitted stream immediately; it blocks subsequent requests.

Nebartva's exact-retry semantics remain unchanged. JTI replay protection is not
an exactly-once effect guarantee; chunk immutability and provider-effect
idempotency remain resource responsibilities.

### Errors and limits

The common HTTP error envelope is
`{"error":{"code":"...","message":"...","retryable":false}}`.
Responses use `Cache-Control: no-store`.

| HTTP | Code                 | Meaning                                                                   |
| ---- | -------------------- | ------------------------------------------------------------------------- |
| 400  | `invalid_argument`   | Invalid metadata, route, interval, body size or digest                    |
| 401  | `unauthenticated`    | Missing, malformed, expired or rejected attestation                       |
| 403  | `permission_denied`  | Verified caller lacks current grant or transport access                   |
| 404  | `not_found`          | Unknown transfer or wrong owner/session/context after identity validation |
| 409  | `transfer_not_ready` | Download preparation not complete                                         |
| 409  | `transfer_in_use`    | Claimed by a running or uncertain provider mutation                       |
| 409  | `conflict`           | Concurrent receiver or changed bytes for an existing chunk                |
| 410  | `transfer_expired`   | An owned transfer's TTL has passed                                        |
| 413  | `too_large`          | Admission/body exceeds the configured limit                               |
| 429  | `quota_exceeded`     | Session or global staging capacity exhausted                              |
| 503  | `unavailable`        | Authority, storage or required provider unavailable                       |

The `message` is fixed per code, identical in every library, and never
carries detail: `Invalid argument`, `Unauthenticated`, `Permission denied`,
`Not found`, `Transfer not ready`, `Transfer in use`, `Conflict`,
`Transfer expired`, `Too large`, `Quota exceeded`, and `Unavailable`. A
failed descriptor's `error` uses the same envelope.

Only 429 and 503 set `retryable:true`; `transfer_not_ready` supplies
`Retry-After: 2`. Retryability concerns preparation or file transport, never an
uncertain provider effect. Authentication errors cannot be used to probe whether
an ID exists. An identity/grant denial takes precedence over record lifecycle.

Default maximum file size is 2 GiB, per-session reserved staging 8 GiB,
global reserved staging 32 GiB, per-session handles 64 and global active
handles 256 (since 2026.11.11.1; before, 4 GiB, 16 GiB, 8 and 32). A transfer
holds its handle from preparation until it is consumed, released or expired,
and a ready download keeps its bytes for the same time. The numbers come from
real use:

- 64 per session covers one agent task: a document viewed page by page (50
  pages is common), several attachments at once, or a batch export, with room
  for transfers not yet released. Eight was used up by routine downloads, and
  four services had to raise it by hand.
- 256 overall is four such sessions busy on one service at once, while still
  bounding the records and staged files one process keeps.
- 8 GiB per session is four maximum-size (2 GiB) files at once, or 64 files of
  128 MiB. A preparing download reserves its operation's maximum until it is
  finalized, so the byte limit, not the handle limit, bounds how many
  unknown-size downloads prepare at once; services with small files set a low
  operation maximum. A ready download reserves only its real size.
- 32 GiB overall keeps the session-to-global ratio of the handles (one to four)
  and bounds staging disk on the host. A service whose staging volume is
  smaller, or whose files are small, configures lower limits.

The `default-*` behavior scenarios pin these values in every library.
Services configure lower domain/storage limits explicitly. Preparation reserves
known size; unknown-size downloads reserve the file limit until finalized.
Ready downloads retain reservation until release/expiry. If the authority or
storage is unavailable, refuse admission; do not accept bytes speculatively.

## Shared client

`nebartva-http upload --metadata transfer.json --file source` and
`nebartva-http download --metadata transfer.json --file destination` are the
common agent commands. `--auth local` is the default and uses the existing
session assertion and signer socket. Local mode requires `--service` and
`--origin`, supplied from trusted deployment configuration; the origin is never
learned from the transfer descriptor. Local signer configuration must mint
30-second attestations for this extension. `--auth ilekun` additionally requires
`--ilekun-url`, `--ilekun-token-file` and `--server`; the last is the assigned
Ilekun alias. `--mcp-version` defaults to `2026-07-28`; selecting
`2025-03-26`, `2025-06-18` or `2025-11-25` uses the corresponding initialization
handshake. Protocol/authentication failures never trigger a silent downgrade.
The credential file is owned by the current UID, mode 0600,
regular, not a symlink. Credentials are not accepted as command-line values.

The resource service sees the same attestation format in both modes. The Ilekun
bearer is sent only to the configured Ilekun MCP endpoint. The client never
prints signatures or token values, follows redirects, forwards browser cookies,
or asks for provider credentials. Missing auth configuration fails without
falling back to the other mode. Raw helper flags remain for non-file signed
HTTP, but file tools/documentation use the two common commands above.

Snapshot/hash upload bytes before signing; keep the snapshot descriptor open.
For files larger than 8 MiB, sign each numbered chunk independently, then sign
completion. Re-running the transport can safely replay identical chunks; no
provider mutation is retried. Downloads larger than 8 MiB use intervals of at
most 8 MiB. Retries use a new
signature and signed interval query, then verify full local size/hash before
publication.
`--resume-from` accepts only a regular partial file no larger than expected.
The companion uses a private temporary output, preserves an existing destination
by default, and supports explicit `--overwrite` only after full verification.
It reports retained partial paths on interrupted downloads.

After the bytes are fully received, the size and SHA-256 verified and the file
published, `nebartva-http download` calls `files_release_transfer` for that
transfer, so its handle and reserved bytes return at once instead of at the end
of the TTL. In local mode it calls the resource's MCP endpoint, the trusted
origin plus `--mcp-path` (default `/mcp`), with `--mcp-version`, and attests the
call like any other request. In Ilekun mode it calls the release tool named in
`ilekun__file_services` (the alias-prefixed `files_release_transfer`) through
Ilekun. A failed, interrupted or unverified download is never released, so the
caller can resume it. A release failure does not fail the download: the command
still exits successfully, writes one diagnostic line to stderr, and reports
`"released": false`; the TTL still cleans up. `--keep` skips the release, for a
caller that will read the same transfer again before it expires. The Go
library exposes the same step as `Transport.Release` with `DownloadFile`, and
`ResourceReleaser` or `IlekunSigner.Release` as the releasing call.

Uploads are not released by the client. An uploaded transfer is still needed
by the consuming domain tool, which the agent calls afterwards; consumption is
terminal and frees the handle and bytes itself. An upload that is never
consumed is released by the agent with `files_release_transfer` or expires.

Build `nebartva-http` from source (`go build ./cmd/nebartva-http`) for each
platform you run agents on; runtime images use the same client.

## Ilekun request signing

Expose `ilekun__sign_http_request` through authenticated MCP. Input is exactly
`server`, `method`, `path_query`, `content_type`, `body_sha256`; add optional
`idempotency_key` with the existing matching-header semantics. When present,
it contains 1–256 visible ASCII bytes (U+0020 through U+007E) other than a
comma, with no leading or trailing space; internal spaces are allowed.
Controls, Unicode, and commas are rejected so all implementations agree on
both bytes and header rendering (a Fetch `Headers` object joins repeated
values with a comma, so a comma would be ambiguous).
No file bytes,
URL, principal, audience, JTI, signer identity or capability is client input.
Output is `url`, `header_name` (`Nebartva-Request`), `attestation`,
`expires_at`.
The token is sensitive; return it only to its authenticated caller and redact it
from diagnostics, traces and audit. MCP clients must keep the result out of
published reports.

For the first implementation this tool signs only this document's transfer
routes. Other signed companion APIs remain outside its policy; do not use a
file migration as permission to sign arbitrary service API/MCP calls.

Add per-registration `http_transfers` configuration with `enabled` (default
false), `origin` (required exact HTTPS origin, no path), and `access` (exactly
`read` or `read_write`). Installation/update rejects the configuration unless
kind is `nebartva`, transport is `http`, and audience is configured.
For existing registrations it remains disabled until explicitly migrated.

Ilekun checks enabled registration, assignment in the current profile, token
validity and transfer policy on every signing call. It derives the destination
and audience from that registration, preserving the same token ID/session used
for MCP calls. `read` permits only GET content routes. `read_write` additionally
permits PUT content/chunks and POST completion. Domain grants are still checked
by the resource; assignment is never proof of a domain grant.

Reject unknown routes, malformed/cross-origin paths, hidden write operations,
client-selected audiences and disabled/revoked callers. Mint a new JTI for each
request using existing keys and a 30-second expiry. Do not pre-consume its JTI
through a different authorization request. Never return the embedded session
assertion or signing key separately. Already issued attestations have at most
30 seconds of residual validity after token/assignment revocation; immediate
revocation of issued attestations would require a separate shared contract
change and is not claimed here.

## Library parity

The Go (`pkg/filetransfers`), Python (`nebartva-file-transfers`), and npm
(`@oripoto/nebartva-file-transfers`) libraries are one library in three
languages (`AGENTS.md`): identical capabilities and observable behavior, with
only idiomatic API differences. The Python and npm packages release together
at the same version (see [releases](releases.md)).
Every behavior below is pinned by
[`contracts/file-transfers/fixtures/behavior.json`](../contracts/file-transfers/README.md),
which each library runs through its real MCP adapter, HTTP routes, and
service hooks. Where this document was silent, the choices are:

- HTTP checks run in this order: misconfiguration (503); credentials: exactly
  one non-empty `Nebartva-Request` without surrounding whitespace or a comma,
  and no `Authorization`, `Proxy-Authorization`, `Cookie`, or
  `Agent-Session` (401); a `Range` header (400); the route (400); at most one
  `Content-Type` and one valid `Idempotency-Key`, neither with a comma (400);
  body buffering (413, or 503 when the buffer slots are busy); the authority;
  then, for a `read` registration, any non-GET is `permission_denied` before
  the record is consulted.
- A body that must be empty (completion, GET) is `invalid_argument`. A body
  longer than its reservation, or a whole-file `PUT` of an upload larger than
  one chunk, is `too_large`. The chunk routes serve any non-empty upload,
  including one of at most one chunk; an empty file uses the whole-file route.
  Completion without every chunk is `transfer_not_ready`. A `PUT` to a
  download or a `GET` of an upload is `invalid_argument`.
- An identical retry of an accepted upload, or completion of a ready upload,
  succeeds unchanged.
- An owned transfer past its TTL is `transfer_expired` for every operation,
  including status and release, until its record is removed one hour later
  (`not_found`); admission runs that cleanup.
- Release of a terminal transfer succeeds and leaves it unchanged; a failed
  download stays failed.
- A second consumption of a consumed upload is `transfer_not_ready`.
- Download responses use `Content-Type: application/octet-stream` with
  `X-Content-Type-Options: nosniff`, whatever the descriptor's media type.
- Download preparation always returns `preparing` and reads the producer in
  the background; it becomes `ready`, or `failed` with `too_large` above the
  reservation and `unavailable` otherwise (size and digest stay null).
  Preparations start at once and run concurrently, never queued; each
  reserves a handle and the operation maximum, so only the session and global
  handle and byte limits bound them (`quota_exceeded`). There is no separate
  producer limit.
  Releasing a preparing download stops it. Once preparation accepts a source,
  the store owns it and closes it; the caller closes it only when preparation
  is refused.
- An approved standing grant (no expiry) is accepted everywhere.
- Operation context schemas are strict, self-contained objects: type
  `object`, `additionalProperties: false`, no `$ref`, `$dynamicRef`, `$id`,
  `$dynamicAnchor`, `$anchor`, `$recursiveRef`, or `$recursiveAnchor`
  anywhere, and valid Draft 2020-12. Contexts are validated against them
  before the service resolver runs. Resolved context and authorization
  numbers are integers within the JSON safe range.
- Limits are positive safe integers; per-session bytes and handles do not
  exceed the global ones, and the file limit does not exceed per-session
  bytes. An operation limit above the store's file limit is capped by it.
- Tool definitions are identical: names, descriptions, input schemas (the
  upload schema binds each operation's context with `allOf` and `if`/`then`),
  annotations (`readOnlyHint`, `destructiveHint` false, `idempotentHint`,
  `openWorldHint` false), and `_meta` kinds. Invalid tool arguments answer
  the `invalid_argument` envelope, never an SDK validation error.
- The companion usage resource `skill://nebartva/file-transfers`
  (`file_transfers_usage`, `text/markdown`) has one text; the host's MCP
  authentication protects it like any resource.
- Services reconcile an uncertain claim through the registration in every
  language (Go `Registration.ReconcileUpload`).

The transfer client (`nebartva-http`, Ilekun signing helpers, credential
files) is Go only, by design: it is the single shared client. The Python and
npm libraries implement the service side only, and Ilekun signs requests
without moving bytes, so the release after a verified download exists only in
the Go client and needs no counterpart elsewhere.

## Verification

No service is considered compatible merely because its metadata matches this
schema. It must pass actual file transfer tests with both signer modes through
the real gateway, application and Nebartva, plus its service-specific consume
or download verification. Fixture-authority tests are reported separately.
