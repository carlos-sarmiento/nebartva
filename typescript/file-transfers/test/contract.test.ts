import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  CHUNK_SIZE_BYTES,
  EMPTY_SHA256,
  validateDigest,
  sha256,
  validateDescriptor,
  validateFilename,
  validateMimeType,
  validatePrepareUpload,
  validateResourceCapabilities,
  validateGatewayCapabilities,
  validateSigningInput,
  validateToolMetadata,
  parseTransferRoute,
  validateOrigin,
  ContractError,
} from "../src/index.ts";

const id = "dddddddd-eeee-4fff-8aaa-bbbbbbbbbbbb";
const contentPath = `/mcp/transfers/${id}/content`;
const descriptor = {
  transfer_id: id,
  service_id: "example",
  direction: "upload",
  status: "reserved",
  filename: "binary.dat",
  mime_type: "application/octet-stream",
  size_bytes: 0,
  sha256: EMPTY_SHA256,
  expires_at: 1793840400,
  url: `https://files.example${contentPath}`,
  chunk_size_bytes: CHUNK_SIZE_BYTES,
};
test("manifest version follows calendar package policy", () => {
  const manifest = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  assert.match(
    manifest.version,
    /^\d{4}\.(?:[1-9]|1[0-2])\.(?:[1-9]|[12]\d|3[01])(?:-[1-9]\d*)?$/,
  );
});
test("canonical digest validates bytes, rejects encodings Buffer accepts permissively", () => {
  assert.equal(sha256(new Uint8Array()), EMPTY_SHA256);
  assert.equal(validateDigest(EMPTY_SHA256), EMPTY_SHA256);
  for (const digest of [
    EMPTY_SHA256 + "=",
    EMPTY_SHA256.slice(0, -1) + "V",
    "a".repeat(64),
    EMPTY_SHA256.replace("-", "+"),
    " " + EMPTY_SHA256,
    Buffer.from(EMPTY_SHA256).toString("base64url"),
  ]) {
    assert.throws(() => validateDigest(digest), ContractError);
  }
});
test("descriptor pins exact origin, canonical UUID and route, rejects credential metadata", () => {
  assert.equal(
    validateDescriptor(descriptor, "https://files.example").transfer_id,
    id,
  );
  for (const patch of [
    { url: `https://other.example${contentPath}` },
    { url: `https://files.example${contentPath}?token=x` },
    { url: `https://user@files.example${contentPath}` },
    { url: `https://files.example:443${contentPath}` },
    { transfer_id: id.toUpperCase() },
    { token: "hidden" },
    { size_bytes: null },
    { sha256: null },
    { chunk_size_bytes: 1 },
    { size_bytes: 9007199254740992 },
    { size_bytes: true },
    { error: { code: "unavailable", message: "outage", retryable: true } },
  ])
    assert.throws(
      () =>
        validateDescriptor(
          { ...descriptor, ...patch },
          "https://files.example",
        ),
      ContractError,
    );
  assert.equal(
    validateDescriptor({
      ...descriptor,
      direction: "download",
      status: "preparing",
      size_bytes: null,
      sha256: null,
    }).status,
    "preparing",
  );
});
test("filenames count code points and reject path separators, controls and lone surrogates", () => {
  assert.equal(validateFilename("📷".repeat(255)), "📷".repeat(255));
  for (const name of [
    "",
    ".",
    "..",
    "a/b",
    "a\\b",
    "x\u0000",
    "\ud800",
    "a".repeat(256),
  ])
    assert.throws(() => validateFilename(name));
  assert.equal(
    validateMimeType("application/vnd.example+json"),
    "application/vnd.example+json",
  );
  for (const mime of [
    "text/plain; charset=utf-8",
    "text",
    "text /plain",
    "text/plain\n",
  ])
    assert.throws(() => validateMimeType(mime));
});
test("prepare requires strict envelope and adapter may enforce operations", () => {
  const input = {
    operation: "attach",
    context: { account: "work" },
    filename: "x",
    mime_type: "text/plain",
    size_bytes: 0,
    sha256: EMPTY_SHA256,
  };
  assert.equal(
    validatePrepareUpload(input, new Set(["attach"])).operation,
    "attach",
  );
  assert.throws(() => validatePrepareUpload(input, new Set(["import"])));
  assert.throws(() => validatePrepareUpload({ ...input, capability: "all" }));
  assert.throws(() => validatePrepareUpload({ ...input, context: [] }));
});
test("read-only capabilities omit prepareUpload and combined metadata has one exact order", () => {
  const resource = {
    role: "resource",
    upload: false,
    download: true,
    auth: "nebartva-request",
    chunkSizeBytes: CHUNK_SIZE_BYTES,
    maxFileBytes: 1,
    tools: {
      status: "files_transfer_status",
      release: "files_release_transfer",
    },
  };
  assert.equal(validateResourceCapabilities(resource).upload, false);
  assert.throws(() =>
    validateResourceCapabilities({
      ...resource,
      tools: { ...resource.tools, prepareUpload: "files_prepare_upload" },
    }),
  );
  assert.throws(() =>
    validateResourceCapabilities({ ...resource, upload: true }),
  );
  validateGatewayCapabilities({
    role: "gateway",
    discoveryTool: "ilekun__file_services",
    signerTool: "ilekun__sign_http_request",
  });
  validateToolMetadata({ kind: ["produces-download", "consumes-upload"] });
  assert.throws(() =>
    validateToolMetadata({ kind: ["consumes-upload", "produces-download"] }),
  );
});
test("request routes reject hidden writes and ambiguous or noncanonical queries", () => {
  const base = {
    server: "example",
    method: "GET",
    path_query: contentPath,
    content_type: "application/octet-stream",
    body_sha256: EMPTY_SHA256,
  };
  assert.equal(validateSigningInput(base, "read").method, "GET");
  assert.deepEqual(
    parseTransferRoute("GET", contentPath + "?offset=0&length=1"),
    { transferId: id, kind: "content", offset: 0, length: 1 },
  );
  for (const path of [
    contentPath + "?length=1&offset=0",
    contentPath + "?offset=00&length=1",
    contentPath + "?offset=0&length=0",
    contentPath + "?offset=0&length=1&x=2",
    contentPath + "?offset=9007199254740992&length=1",
    contentPath.replace("/content", "/chunks/01"),
    "/mcp/transfers/" + id + "/%63ontent",
    "https://evil.example" + contentPath,
    contentPath + "#x",
  ]) {
    assert.throws(() => validateSigningInput({ ...base, path_query: path }));
  }
  assert.throws(() => validateSigningInput({ ...base, method: "PUT" }, "read"));
  assert.throws(() =>
    validateSigningInput({ ...base, body_sha256: sha256(new Uint8Array([1])) }),
  );
  assert.throws(() => validateSigningInput({ ...base, audience: "evil" }));
  assert.throws(() => validateOrigin("https://files.example/"));
});
