# Attested streaming HTTP requests

`nebartva-http` uploads a regular file using the session assertion and Unix
signer socket already available in the agent environment:

```sh
nebartva-http --service gallery --method POST \
  --url https://gallery.example.test/upload \
  --body-file /workspace/report.html --content-type text/html
```

The command hashes the file, rewinds the same descriptor, obtains an attestation,
and streams the file to the HTTPS resource. Redirects are rejected. Credentials
and attestations are never printed. Non-success HTTP responses fail the command.

The signer protocol accepts optional `body_sha256` instead of nonempty
`body_b64`. The digest must be a canonical base64url SHA-256 value. This preserves
the existing method, path, agent, runtime, and service allowlists while avoiding
the signer's small request-body limit for large uploads. Existing clients that
send `body_b64` remain compatible.

A streaming resource must verify the actual received bytes against the signed
digest before exposing an artifact or performing an external write. For
example, a gallery service checks the standing grant before accepting upload
bytes, hashes the stream, and only registers an upload handle after a digest
match. It removes failed uploads.
MCP calls continue to authenticate the exact received body bytes normally.
