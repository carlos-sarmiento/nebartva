import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { connect } from "node:net";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { Authorizer, sha256, standingAccessPolicy } from "../src/index.ts";
import { nodeCallbacks, sendError, verifyNodeRequest, withNebartva } from "../src/node.ts";
import { ATTESTATION, VALIDATION_TOKEN, allowingAuthority, clock, config } from "./helpers.ts";

const authority = allowingAuthority();
const authorizer = new Authorizer(config(), { now: clock, transport: authority.transport });
const content = "z".repeat(3000);
const reserved = sha256(new TextEncoder().encode(content));
const revoked: string[] = [];
const callbacks = nodeCallbacks(config(), {
  validation: standingAccessPolicy("example", "Use example."),
  onRevocation: (notice) => {
    revoked.push(notice.grantId);
  },
});
const mcp = withNebartva(
  authorizer,
  (_req, res, { verified, body, call }) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ kind: verified.kind, agent: verified.agentId, bytes: body?.length, method: call?.method }));
  },
  { bodyLimit: 4096, rejectOtherCredentials: true },
);
const mounted = withNebartva(
  authorizer,
  (_req, res, { verified, call }) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ kind: verified.kind, method: call?.method }));
  },
  { mountPrefix: "/ops" },
);
async function upload(req: IncomingMessage, res: ServerResponse): Promise<void> {
  try {
    const { stream } = await verifyNodeRequest(authorizer, req, { precomputedDigest: () => reserved });
    let size = 0;
    for await (const chunk of stream!) size += chunk.length;
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ stored: size }));
  } catch (error) {
    sendError(res, error);
  }
}

let server: Server;
let port: number;
before(async () => {
  server = createServer(async (req, res) => {
    if (await callbacks(req, res)) return;
    if (req.url?.startsWith("/upload")) return upload(req, res);
    if (req.url?.startsWith("/ops/")) return mounted(req, res);
    return mcp(req, res);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.address() as AddressInfo).port;
});
after(() => server.close());

/** Send exact request bytes (repeated headers, raw targets) and return status and body. */
function raw(request: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const socket = connect(port, "127.0.0.1", () => socket.end(request));
    let data = "";
    socket.on("data", (chunk) => (data += chunk));
    socket.on("error", reject);
    socket.on("close", () => {
      const [head, ...rest] = data.split("\r\n\r\n");
      resolve({ status: Number(head!.split(" ")[1]), body: rest.join("\r\n\r\n") });
    });
  });
}

function rawRequest(target: string, headers: string[], body = ""): string {
  return [`POST ${target} HTTP/1.0`, "Host: x", "Connection: close", `Content-Length: ${Buffer.byteLength(body)}`, ...headers, "", body].join("\r\n");
}

test("verifies with the raw target and exact headers", async () => {
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "read" } });
  const response = await raw(rawRequest("/files/a%20b%2Fc.txt?q=caf%C3%A9", [`Nebartva-Request: ${ATTESTATION}`, "Content-Type: application/json"], body));
  assert.equal(response.status, 200);
  assert.deepEqual(JSON.parse(response.body), { kind: "authorization", agent: "agent-a", bytes: body.length, method: "tools/call" });
  assert.deepEqual(authority.sent.at(-1)!.json.observed_request, {
    method: "POST",
    path_query: "/files/a%20b%2Fc.txt?q=caf%C3%A9",
    headers: { "content-type": "application/json" },
    body_sha256: sha256(new TextEncoder().encode(body)),
  });
});

test("a handler mounted under a prefix classifies on its own path", async () => {
  const before = authority.sent.length;
  const headers = [`Nebartva-Request: ${ATTESTATION}`, "Content-Type: application/json"];
  const discovery = await raw(rawRequest("/ops/mcp", headers, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })));
  assert.equal(discovery.status, 200);
  assert.deepEqual(JSON.parse(discovery.body), { kind: "authentication", method: "tools/list" });
  assert.ok(authority.sent[before]!.url.endsWith("/v1/request-authenticate"));
  const call = await raw(rawRequest("/ops/mcp?a=%2F", headers, JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read" } })));
  assert.equal(call.status, 200);
  assert.deepEqual(JSON.parse(call.body), { kind: "authorization", method: "tools/call" });
  assert.equal(authority.sent[before + 1]!.json.observed_request.path_query, "/ops/mcp?a=%2F");
});

test("repeated headers, other credentials, and oversized bodies are refused before the authority", async () => {
  const before = authority.sent.length;
  const duplicate = await raw(rawRequest("/mcp", [`Nebartva-Request: ${ATTESTATION}`, "Content-Type: application/json", "content-type: text/plain"], "{}"));
  assert.deepEqual([duplicate.status, JSON.parse(duplicate.body)], [401, { error: "headers_invalid" }]);
  const mixed = await raw(rawRequest("/mcp", [`Nebartva-Request: ${ATTESTATION}`, "Cookie: a=b"], "{}"));
  assert.equal(mixed.status, 401);
  const large = await raw(rawRequest("/mcp", [`Nebartva-Request: ${ATTESTATION}`], "x".repeat(5000)));
  assert.deepEqual([large.status, JSON.parse(large.body)], [413, { error: "request_too_large" }]);
  assert.equal(authority.sent.length, before);
});

test("streaming upload with a precomputed digest", async () => {
  const ok = await raw(rawRequest("/upload/1", [`Nebartva-Request: ${ATTESTATION}`, "Content-Type: application/octet-stream"], content));
  assert.deepEqual([ok.status, JSON.parse(ok.body)], [200, { stored: 3000 }]);
  assert.equal(authority.sent.at(-1)!.json.observed_request.body_sha256, reserved);
  const tampered = await raw(rawRequest("/upload/1", [`Nebartva-Request: ${ATTESTATION}`], "q".repeat(3000)));
  assert.deepEqual([tampered.status, JSON.parse(tampered.body)], [400, { error: "body_digest_mismatch" }]);
});

test("callback routes", async () => {
  const body = JSON.stringify({ agent_id: "agent-a", session_fingerprint: "f", type: "example.access", payload: { resource: "example" }, requested: { scope: "session", standing: false, ttl_seconds: 60 } });
  const validate = await raw(rawRequest("/.well-known/nebartva/validate", [`Authorization: Bearer ${VALIDATION_TOKEN}`], body));
  assert.deepEqual([validate.status, JSON.parse(validate.body)], [200, { valid: false, rejection_code: "scope_unsupported" }]);
  const revoke = await raw(rawRequest("/.well-known/nebartva/revocations", [`Authorization: Bearer ${VALIDATION_TOKEN}`], '{"grant_id":"g-9","revoked_at":"2026-08-28T00:20:00Z"}'));
  assert.equal(revoke.status, 204);
  assert.deepEqual(revoked, ["g-9"]);
  const unauthenticated = await raw(rawRequest("/.well-known/nebartva/revocations", [], '{"grant_id":"g"}'));
  assert.equal(unauthenticated.status, 401);
});
