# Scoped approval metadata feed

`GET /v1/approvals/pending` is available only on the machine ServiceHandler.
It uses a dedicated `Authorization: Bearer` credential that belongs to an
approval reader, identified by a stable opaque reader ID.

## Managing readers

Readers are durable registrations in the database, managed from the operator
UI under **Administration → Approval readers**. An operator can add a reader,
edit its description, rotate its credential, disable or enable it, and delete
it once disabled. The description is optional display text (one line, at most
200 characters) for where the reader runs or what it is for; it changes no
access.
Every change needs the operator CSRF token and is audited
(`approval_reader.created`, `approval_reader.credential_rotated`,
`approval_reader.enabled`, `approval_reader.disabled`,
`approval_reader.description_changed`, `approval_reader.deleted`) under the
operator's principal.

Nebartva generates each credential: 48 random bytes as 64 unpadded base64url
characters. The create and rotate responses carry it exactly once; the
database keeps only its SHA-256 hash, and the reader list never returns
credentials or hashes. Rotation invalidates the previous credential at once,
so install the new one in the reader's configuration and restart the
reader. The list also shows each reader's last successful feed read since the
process started; it is held in memory so the feed itself stays SELECT-only.

Reader IDs use 1–64 lowercase letters, digits, `_`, or `-`. A reader
credential can never equal a service or validation-callback credential or
another reader's: the store refuses the collision in either direction.

The operator endpoints, all on the public listener behind the forward-auth
proxy, are:

| Method | Path                                      | Body                               |
| ------ | ----------------------------------------- | ---------------------------------- |
| GET    | `/operator/api/approval-readers`          | none                               |
| POST   | `/operator/api/approval-readers/create`   | `{"reader_id", "description"?}`    |
| POST   | `/operator/api/approval-readers/rotate`   | `{"reader_id"}`                    |
| POST   | `/operator/api/approval-readers/state`    | `{"reader_id", "enabled": <bool>}` |
| POST   | `/operator/api/approval-readers/describe` | `{"reader_id", "description"}`     |
| POST   | `/operator/api/approval-readers/delete`   | `{"reader_id"}`                    |

## YAML import

The `approval_readers` map in configuration is a one-time import source,
like the legacy `agents` and `services` lists:

```yaml
approval_readers:
  wall-display:
    token: <URL-safe opaque token of 32–4096 characters>
```

Keep the token in a protected configuration file, not in version control. The
first startup that finds at least one YAML reader imports
every entry (audited as `approval_reader.imported`) and records the import.
From then on, and also as soon as an operator changes the reader registry,
the YAML map is ignored: stale YAML never recreates a deleted reader or
restores a rotated credential. An empty or absent map imports nothing. The
YAML map is still validated at startup. The retired list form
(`- id: wall-display`), which a configuration renderer merged with tokens by
position, fails startup. Readers are not humans and name no operator subject;
a `subject` or `id` key, like any other unknown key, fails startup.

A reader with no enabled registration has no access. Signed agent JWTs are not
reader keys. The schema change only adds the `approval_readers` table, so an
older image still starts on the same database; it reads readers from YAML
again and does not see readers added in the UI.

## Scope

The credential authorizes only this metadata read, not grant creation, grant
status, releases, MCP mutations, or operator decisions. The route reads no
gateway or forwarded identity headers or query parameters. The
scope is the existing global operator pending dataset, not only requests initiated
by the reader. Approval decisions remain in the normal human action surfaces.

## Response contract

The JSON envelope contains `schema_version: 1`,
`scope: {kind: "operator-pending", reader_id: "configured-reader-id"}`, an RFC3339
`checked_at`, a boolean `truncated`, and an `items` array (including for empty
results). Each item contains `id`, `kind` (`grant` or `release`), `agent_id`,
`service_id`, `title`, `purpose`, `capability`, `created_at`, an optional
`expires_at`, and a safe same-origin `/operator/` URL. Subjects, nonces, CSRF,
options, session identities, raw/canonical payloads, additional data, grants,
and authorization history are excluded.

Only pending, unexpired grant requests and actionable pending releases of
unrevoked, unexpired grants are included. Resolved, expired, or revoked targets
disappear. One SELECT statement provides a consistent view and does not settle
expiry, issue nonces, audit, or invoke OperatorSnapshot.

Rows are ordered by creation time, then ID, then kind. The read has a 201-row
lookahead and returns at most 200 items. Response JSON is bounded to 524288 bytes;
a shorter prefix may be returned with `truncated: true`. Purpose and title are
bounded to 1000 and 500 characters respectively. Responses use
`Cache-Control: no-store` and `Vary: Authorization`.

Invalid, disabled, or deleted credentials return 401. A datastore failure while
checking the credential returns 503. Client scope/filter queries return 400.
Methods other than GET are denied. Datastore failure returns a fixed 503 error,
never a successful empty response. No query/action fragments survive in operator
links.

## Activation and verification

Deploy the validated reader-capable image before activating reader configuration.
Existing YAML readers import on the first start of an image with reader
management; their credentials are unchanged, so readers keep working. Preserve
all other configuration.

Tests cover real SQLite query-only enforcement, unchanged request/release nonces,
expiry preservation, deterministic bounded reads, request and release resolution,
role separation, safe links, and credential configuration failures.

## Optional originating channel

Pending grant metadata can include `origin_channel` with `kind: "ikat"`, a UUID
`id`, and a safe HTTPS `url`. These come only from the stored request channel and
the configured Ikat origin. Releases use the original grant request channel.
Missing, non-Ikat, or malformed references are omitted, so requests sent to the
operator channel never carry `origin_channel`. No channel names, session
identities, proofs, payloads, credentials, or decision nonces are included. The
feed remains SELECT-only with unchanged reader scope and output bounds.

The channel route is the existing Ikat `/channels/{id}` route. This is navigation,
not an approval action. A channel name is deliberately not inferred or fetched.
Deploy a compatible consumer first: its strict parser must accept this
optional field before a new producer emits it. Existing metadata without the
field remains valid; no config or credential rotation is needed.
