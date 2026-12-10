import { test } from "node:test";
import type { TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono } from "hono";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  TransferStore,
  TransferFailure,
  sha256,
  EMPTY_SHA256,
  CHUNK_SIZE_BYTES,
  EXTENSION_ID,
} from "../src/index.ts";
import {
  registerHono,
  registerMCP,
  USAGE_URI,
  capabilities,
} from "../src/adapters.ts";

async function harness(t: TestContext, readonly = false) {
  const directory = await mkdtemp(join(tmpdir(), "nebartva-adapter-"));
  const calls: unknown[] = [];
  const store = await TransferStore.create({
    directory,
    serviceId: "synthetic",
    origin: "https://files.example.test",
    access: readonly ? "read" : "read_write",
    operations: [
      {
        id: "synthetic.import",
        upload: true,
        download: true,
        maxFileBytes: CHUNK_SIZE_BYTES,
        contextSchema: {
          type: "object",
          properties: {},
          additionalProperties: false,
        },
        resolve(context) {
          if (Object.keys(context).length !== 0)
            throw new TransferFailure(
              "invalid_argument",
              "Context must be empty",
            );
          return {
            context: {},
            authorization: { operation: "synthetic.import" },
          };
        },
      },
    ],
    authority: {
      async authorize(
        request: {
          denied: boolean;
          attestation?: string;
          signed?: Map<string, string>;
        },
        requirement,
        binding,
      ) {
        calls.push({ requirement, binding });
        // Stands in for Nebartva comparing the signed digest with the binding.
        if (
          request.signed &&
          request.signed.get(request.attestation ?? "") !== binding?.body_sha256
        )
          throw new TransferFailure("unauthenticated", "Binding mismatch");
        if (request.denied)
          throw new TransferFailure("permission_denied", "Denied");
        return {
          agentId: "synthetic-agent",
          sessionFingerprint: "synthetic-session",
          grantExpiresAt: Math.floor(Date.now() / 1000) + 600,
        };
      },
    },
  });
  t.after(async () => {
    await store.close();
    await rm(directory, { force: true, recursive: true });
  });
  return { store, calls };
}
const request = { denied: false };
const source = async function* (bytes: Uint8Array) {
  yield bytes;
};
// The digest argument is the agent's claim. The adapter never reads it.
const headers = (digest = EMPTY_SHA256) => ({
  "Nebartva-Request": "synthetic-not-cryptographic",
  "Content-Type": "application/octet-stream",
  "X-Synthetic-Digest": digest,
});
test("Hono adapter validation: shared engine handles raw upload, rejects mixed credentials and maps errors", async (t) => {
  const h = await harness(t);
  const app = new Hono<{ Variables: { identity: string }; Bindings: { ingress: string } }>();
  registerHono(app, h.store, {
    request: () => request,
    pathQuery: (c) => {
      const u = new URL(c.req.url);
      return u.pathname + u.search;
    },
  });
  const bytes = Buffer.from([0, 255]);
  const d = await h.store.prepareUpload(request, {
    operation: "synthetic.import",
    context: {},
    filename: "x.bin",
    mime_type: "application/octet-stream",
    size_bytes: bytes.length,
    sha256: sha256(bytes),
  });
  const missing = await app.request(d.url, { method: "PUT", body: bytes });
  assert.equal(missing.status, 401);
  assert.equal(missing.headers.get("Cache-Control"), "no-store");
  const mixed = await app.request(d.url, {
    method: "PUT",
    headers: {
      ...headers(d.sha256!),
      Authorization: "Bearer should-not-be-used",
    },
    body: bytes,
  });
  assert.equal(mixed.status, 401);
  const uploaded = await app.request(d.url, {
    method: "PUT",
    headers: headers(d.sha256!),
    body: bytes,
  });
  assert.equal(uploaded.status, 200);
  assert.equal((await uploaded.json()).status, "ready");
  const wrongBody = await app.request(d.url.replace("/content", "/complete"), {
    method: "POST",
    headers: headers(),
    body: "unexpected",
  });
  assert.equal(wrongBody.status, 413);
  assert.equal((await h.store.status(request, d.transfer_id)).status, "ready");
  const completed = await app.request(d.url.replace("/content", "/complete"), {
    method: "POST",
    headers: headers(),
  });
  assert.equal(completed.status, 200);
});
test("Hono adapter validation: preparing download returns Retry-After and finalized bytes stay outside JSON", async (t) => {
  const h = await harness(t);
  const app = new Hono();
  registerHono(app, h.store, {
    request: () => request,
    pathQuery: (c) => new URL(c.req.url).pathname + new URL(c.req.url).search,
  });
  let start!: () => void;
  const latch = new Promise<void>((resolve) => {
    start = resolve;
  });
  const bytes = Buffer.from([0, 255]);
  const d = await h.store.prepareDownload(
    request,
    {
      operation: "synthetic.import",
      context: {},
      filename: "x.bin",
      mimeType: "application/octet-stream",
    },
    async function* () {
      await latch;
      yield bytes;
    },
  );
  const preparing = await app.request(d.url, { headers: headers() });
  assert.equal(preparing.status, 409);
  assert.equal(preparing.headers.get("Retry-After"), "2");
  start();
  for (let i = 0; i < 100; i++) {
    if ((await h.store.status(request, d.transfer_id)).status === "ready")
      break;
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
  const downloaded = await app.request(d.url, { headers: headers() });
  assert.equal(downloaded.status, 200);
  assert.equal(downloaded.headers.get("Content-Length"), "2");
  assert.deepEqual(Buffer.from(await downloaded.arrayBuffer()), bytes);
  const range = await app.request(d.url, {
    headers: { ...headers(), Range: "bytes=0-1" },
  });
  assert.equal(range.status, 400);
});
test("MCP SDK validation: initialize preserves capability and lifecycle metadata, strict schema rejects unknowns", async (t) => {
  const h = await harness(t);
  const server = new McpServer({
    name: "synthetic-transfer-fixture",
    version: "2026.11.5",
  });
  server.server.registerCapabilities({ extensions: { "pw.oripoto/fixture": { preserved: true } } });
  registerMCP(server, h.store, { request: () => request });
  const client = new Client({
    name: "synthetic-client-fixture",
    version: "2026.11.5",
  });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  t.after(async () => {
    await client.close();
    await server.close();
  });
  const caps = client.getServerCapabilities();
  assert.deepEqual(caps?.extensions?.[EXTENSION_ID], capabilities(h.store));
  assert.deepEqual(caps?.extensions?.["pw.oripoto/fixture"], { preserved: true });
  const tools = await client.listTools();
  assert.deepEqual(tools.tools.map((tool) => tool.name).sort(), [
    "files_prepare_upload",
    "files_release_transfer",
    "files_transfer_status",
  ]);
  assert.deepEqual(
    tools.tools.find((tool) => tool.name === "files_prepare_upload")?._meta?.[
      EXTENSION_ID
    ],
    { kind: "prepare-upload" },
  );
  const preparationSchema = tools.tools.find(
    (tool) => tool.name === "files_prepare_upload",
  )!.inputSchema;
  assert.ok(
    JSON.stringify(preparationSchema).includes('"additionalProperties":false'),
  );
  assert.deepEqual(preparationSchema.allOf, [
    {
      if: {
        properties: { operation: { const: "synthetic.import" } },
        required: ["operation"],
      },
      then: {
        properties: {
          context: {
            type: "object",
            properties: {},
            additionalProperties: false,
          },
        },
      },
    },
  ]);
  const input = {
    operation: "synthetic.import",
    context: {},
    filename: "x",
    mime_type: "application/octet-stream",
    size_bytes: 0,
    sha256: EMPTY_SHA256,
  };
  const extra = await client.callTool({
    name: "files_prepare_upload",
    arguments: { ...input, capability: "untrusted" },
  });
  assert.equal(extra.isError, true);
  const wrongContext = await client.callTool({
    name: "files_prepare_upload",
    arguments: { ...input, context: { unexpected: "field" } },
  });
  assert.equal(wrongContext.isError, true);
  const prepared = await client.callTool({
    name: "files_prepare_upload",
    arguments: input,
  });
  assert.ok(
    (prepared.structuredContent as { transfer_id?: string })?.transfer_id,
  );
  const skill = await client.readResource({ uri: USAGE_URI });
  assert.ok(
    skill.contents.some(
      (content) =>
        "text" in content && content.text.includes("nebartva-http upload"),
    ),
  );
});
test("MCP SDK validation: read-only registration hides upload preparation and retains download cleanup", async (t) => {
  const h = await harness(t, true);
  const server = new McpServer({
    name: "synthetic-readonly",
    version: "2026.11.5",
  });
  registerMCP(server, h.store, { request: () => request });
  const client = new Client({ name: "synthetic-client", version: "2026.11.5" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(b);
  await client.connect(a);
  t.after(async () => {
    await client.close();
    await server.close();
  });
  assert.equal(
    (
      client.getServerCapabilities()?.extensions?.[EXTENSION_ID] as {
        upload: boolean;
      }
    ).upload,
    false,
  );
  assert.deepEqual(
    (await client.listTools()).tools.map((tool) => tool.name).sort(),
    ["files_release_transfer", "files_transfer_status"],
  );
});

test("Hono adapter validation: the attestation's digest claim has no effect", async (t) => {
  const h = await harness(t);
  const signed = new Map<string, string>();
  const app = new Hono();
  registerHono(app, h.store, {
    request: (c) => ({
      denied: false,
      attestation: c.req.header("Nebartva-Request"),
      signed,
    }),
    pathQuery: (c) => new URL(c.req.url).pathname + new URL(c.req.url).search,
  });
  const forged = sha256(Buffer.from("attacker-chosen"));
  const sign = (digest: string, claim: string) => {
    const payload = Buffer.from(
      JSON.stringify({ request: { body_sha256: claim } }),
    ).toString("base64url");
    const token = `synthetic.${payload}.${signed.size}`;
    signed.set(token, digest);
    return {
      "Nebartva-Request": token,
      "Content-Type": "application/octet-stream",
    };
  };
  const put = (url: string, digest: string, claim: string, body: Uint8Array<ArrayBuffer>) =>
    app.request(url, { method: "PUT", headers: sign(digest, claim), body });
  const complete = (url: string) =>
    app.request(url, { method: "POST", headers: sign(EMPTY_SHA256, forged) });
  const prepare = (bytes: Buffer) =>
    h.store.prepareUpload(
      { denied: false },
      {
        operation: "synthetic.import",
        context: {},
        filename: "x.bin",
        mime_type: "application/octet-stream",
        size_bytes: bytes.length,
        sha256: sha256(bytes),
      },
    );
  const status = async (id: string) =>
    (await h.store.status({ denied: false }, id)).status;

  // Whole upload: bound to the reservation digest before any read.
  const whole = Buffer.from("whole-file");
  const d = await prepare(whole);
  assert.equal((await put(d.url, forged, forged, whole)).status, 401);
  const other = Buffer.from("other-file");
  assert.equal((await put(d.url, d.sha256!, sha256(other), other)).status, 400);
  assert.equal(await status(d.transfer_id), "reserved");
  const uploaded = await put(d.url, d.sha256!, forged, whole);
  assert.equal(uploaded.status, 200);
  assert.equal(await status(d.transfer_id), "ready");

  // Chunked upload: each chunk is bound to the digest of received bytes.
  const data = Buffer.alloc(CHUNK_SIZE_BYTES + 5, "c");
  data[0] = 0x61;
  data[data.length - 1] = 0x7a;
  const operation = h.store.options.operations[0]!;
  operation.maxFileBytes = data.length;
  const chunked = await prepare(data);
  const base = chunked.url.replace(/\/content$/, "");
  const first = Buffer.from(data.subarray(0, CHUNK_SIZE_BYTES));
  const last = Buffer.from(data.subarray(CHUNK_SIZE_BYTES));
  const tampered = Buffer.concat([Buffer.from("x"), first.subarray(1)]);
  assert.equal(
    (await put(`${base}/chunks/0`, sha256(first), sha256(tampered), tampered))
      .status,
    401,
  );
  assert.equal((await complete(`${base}/complete`)).status, 409);
  assert.equal(
    (await put(`${base}/chunks/0`, sha256(first), forged, first)).status,
    200,
  );
  assert.equal(
    (await put(`${base}/chunks/1`, sha256(last), forged, last)).status,
    200,
  );
  const done = await complete(`${base}/complete`);
  assert.equal(done.status, 200);
  assert.equal((await done.json()).status, "ready");

  // A body longer than one chunk is refused before the authority is asked.
  const calls = h.calls.length;
  const oversized = Buffer.concat([first, Buffer.from("x")]);
  assert.equal(
    (await put(`${base}/chunks/0`, sha256(oversized), forged, oversized)).status,
    413,
  );
  assert.equal(h.calls.length, calls);

  // An unknown transfer is authenticated with the observed body's digest.
  const unknown = Buffer.from("unknown");
  const missing = await put(
    "https://files.example.test/mcp/transfers/00000000-0000-4000-8000-000000000000/content",
    sha256(unknown),
    forged,
    unknown,
  );
  assert.equal(missing.status, 404);
  const lastCall = h.calls.at(-1) as {
    requirement: unknown;
    binding: { body_sha256: string };
  };
  assert.equal(lastCall.requirement, null);
  assert.equal(lastCall.binding.body_sha256, sha256(unknown));
});
