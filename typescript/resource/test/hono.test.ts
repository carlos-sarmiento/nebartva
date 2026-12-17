import assert from "node:assert/strict";
import { test } from "node:test";
import { Hono } from "hono";
import { Authorizer, jsonRpcErrorRenderer, sha256 } from "../src/index.ts";
import type { Verified } from "../src/index.ts";
import { getVerified, nebartva, nebartvaCallbacks } from "../src/hono.ts";
import type { NebartvaVariables } from "../src/hono.ts";
import { ATTESTATION, VALIDATION_TOKEN, allowingAuthority, clock, config } from "./helpers.ts";

type AppEnv = { Variables: NebartvaVariables };
const rpc = (method: string, params: object = {}) => JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
const signed = (body: string, headers: Record<string, string> = {}): RequestInit => ({
  method: "POST",
  headers: { "nebartva-request": ATTESTATION, "content-type": "application/json", ...headers },
  body,
});

function app(options: Parameters<typeof nebartva>[1] = {}) {
  const authority = allowingAuthority();
  const authorizer = new Authorizer(config(), { now: clock, transport: authority.transport });
  const hono = new Hono<AppEnv>();
  hono.use("/mcp", nebartva<AppEnv>(authorizer, options));
  hono.post("/mcp", async (c) => {
    const verified: Verified = c.get("nebartva");
    const raw = await c.req.raw.clone().text();
    const parsed = await c.req.json();
    return c.json({ kind: verified.kind, agent: getVerified(c).agentId, method: parsed.method, raw });
  });
  return { hono, authority };
}

test("buffers, verifies, and replays the body to the route", async () => {
  const { hono, authority } = app();
  const body = rpc("tools/call", { name: "read" });
  const response = await hono.request("/mcp", signed(body));
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { kind: "authorization", agent: "agent-a", method: "tools/call", raw: body });
  assert.equal(authority.sent.length, 1);
  assert.equal(authority.sent[0]!.json.observed_request.body_sha256, sha256(new TextEncoder().encode(body)));
  assert.equal(authority.sent[0]!.json.observed_request.path_query, "/mcp");
  const discovery = await hono.request("/mcp", signed(rpc("initialize")));
  assert.equal((await discovery.json()).kind, "authentication");
});

test("an app mounted under a prefix classifies on its own paths", async () => {
  const authority = allowingAuthority();
  const authorizer = new Authorizer(config(), { now: clock, transport: authority.transport });
  const hono = new Hono<AppEnv>();
  hono.use("/ops/*", nebartva<AppEnv>(authorizer, { mountPrefix: "/ops" }));
  hono.post("/ops/mcp", async (c) => c.json({ kind: c.get("nebartva").kind }));
  const discovery = await hono.request("/ops/mcp", signed(rpc("tools/list")));
  assert.equal((await discovery.json()).kind, "authentication");
  assert.ok(authority.sent[0]!.url.endsWith("/v1/request-authenticate"));
  const call = await hono.request("/ops/mcp?a=1&b=%2F", signed(rpc("tools/call", { name: "read" })));
  assert.equal((await call.json()).kind, "authorization");
  assert.equal(authority.sent[1]!.json.observed_request.path_query, "/ops/mcp?a=1&b=%2F");
});

test("a resolver picks the capability from the parsed tool call", async () => {
  const { hono, authority } = app({
    resolve: ({ call }) =>
      call?.method === "tools/call" && call.params?.name === "restart"
        ? { capability: { type: "example.restart", payload: { container: String((call.params.arguments as { container?: string })?.container) } } }
        : undefined,
  });
  await hono.request("/mcp", signed(rpc("tools/call", { name: "restart", arguments: { container: "web" } })));
  assert.deepEqual(authority.sent[0]!.json.capability, { type: "example.restart", payload: { container: "web" }, scope: "session" });
});

test("denials: missing attestation, other credentials, oversized body", async () => {
  const { hono, authority } = app({ rejectOtherCredentials: true, bodyLimit: 64 });
  const missing = await hono.request("/mcp", { method: "POST", body: rpc("tools/call") });
  assert.deepEqual([missing.status, await missing.json()], [401, { error: "attestation_required" }]);
  const mixed = await hono.request("/mcp", signed(rpc("ping"), { authorization: "Bearer x" }));
  assert.deepEqual([mixed.status, await mixed.json()], [401, { error: "headers_invalid" }]);
  const large = await hono.request("/mcp", signed(rpc("tools/call", { pad: "x".repeat(100) })));
  assert.deepEqual([large.status, await large.json()], [413, { error: "request_too_large" }]);
  assert.equal(authority.sent.length, 0);
});

test("JSON-RPC denial renderer", async () => {
  const denying = new Authorizer(config(), {
    now: clock,
    transport: async () => ({
      status: 200,
      body: JSON.stringify({ version: "nebartva.request-authorization.v1", allowed: false, expires_at: null, reason: "no_matching_grant", retry: false }),
    }),
  });
  const hono = new Hono();
  hono.use("/mcp", nebartva(denying, { renderError: jsonRpcErrorRenderer({ httpStatus: 200 }) }));
  hono.post("/mcp", (c) => c.text("unreachable"));
  const response = await hono.request("/mcp", signed(rpc("tools/call", { name: "read" })));
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.id, 1);
  assert.deepEqual(body.error.data, { error: "grant_required", service: "example", type: "example.access", payload: { resource: "example" }, reason: "no_matching_grant" });
});

test("Node raw headers and raw target are preferred when present", async () => {
  const { hono, authority } = app();
  const env = { incoming: { url: "/mcp?", rawHeaders: ["Nebartva-Request", ATTESTATION, "Content-Type", "application/json", "content-type", "text/plain"] } };
  const duplicate = await hono.request("/mcp", signed(rpc("tools/call")), env);
  assert.deepEqual([duplicate.status, await duplicate.json()], [401, { error: "headers_invalid" }]);
  env.incoming.rawHeaders = ["Nebartva-Request", ATTESTATION, "Content-Type", "application/json"];
  assert.equal((await hono.request("/mcp", signed(rpc("tools/call")), env)).status, 200);
  assert.equal(authority.sent.at(-1)!.json.observed_request.path_query, "/mcp");
});

test("streaming route: authorize with a precomputed digest, verify while reading", async () => {
  const authority = allowingAuthority();
  const authorizer = new Authorizer(config(), { now: clock, transport: authority.transport });
  const content = "x".repeat(5000);
  const reserved = sha256(new TextEncoder().encode(content));
  const events: string[] = [];
  const hono = new Hono<AppEnv>();
  hono.use(
    "/upload/*",
    nebartva<AppEnv>(authorizer, {
      precomputedDigest: () => {
        events.push("digest");
        return reserved;
      },
      verify: { capability: { type: "example.upload", payload: { resource: "example" } } },
    }),
  );
  hono.put("/upload/:id", async (c) => {
    events.push(`authorized:${authority.sent.length}`);
    try {
      const text = await c.req.raw.text();
      return c.json({ stored: text.length, agent: c.get("nebartva").agentId });
    } catch (error) {
      return c.json({ error: (error as { category?: string }).category ?? "unknown" }, 400);
    }
  });
  const put = (body: string) =>
    hono.request("/upload/1", { method: "PUT", headers: { "nebartva-request": ATTESTATION, "content-type": "application/octet-stream" }, body });
  const ok = await put(content);
  assert.deepEqual(await ok.json(), { stored: 5000, agent: "agent-a" });
  assert.equal(authority.sent[0]!.json.observed_request.body_sha256, reserved);
  assert.deepEqual(events, ["digest", "authorized:1"]);
  const tampered = await put("y".repeat(5000));
  assert.deepEqual([tampered.status, await tampered.json()], [400, { error: "body_digest_mismatch" }]);
});

test("callback routes", async () => {
  const notices: string[] = [];
  const hono = new Hono();
  nebartvaCallbacks(hono, config(), {
    validation: (await import("../src/index.ts")).standingAccessPolicy("example", "Use example."),
    onRevocation: (notice) => {
      notices.push(notice.grantId);
    },
  });
  const auth = { authorization: `Bearer ${VALIDATION_TOKEN}`, "content-type": "application/json" };
  const validate = await hono.request("/.well-known/nebartva/validate", {
    method: "POST",
    headers: auth,
    body: JSON.stringify({ agent_id: "agent-a", session_fingerprint: "f", type: "example.access", payload: { resource: "example" }, requested: { scope: "agent", standing: true } }),
  });
  assert.equal(validate.status, 200);
  assert.equal((await validate.json()).valid, true);
  const revoke = await hono.request("/.well-known/nebartva/revocations", { method: "POST", headers: auth, body: '{"grant_id":"g-1"}' });
  assert.equal(revoke.status, 204);
  assert.deepEqual(notices, ["g-1"]);
  const get = await hono.request("/.well-known/nebartva/revocations");
  assert.deepEqual([get.status, get.headers.get("allow")], [405, "POST"]);
});
