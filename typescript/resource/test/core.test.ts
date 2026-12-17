import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { inspect } from "node:util";
import {
  Authorizer,
  ResourceError,
  ValidationRejection,
  grantTablePolicy,
  jsonRpcErrorRenderer,
  loadConfig,
  parseStrictJson,
  renderJsonError,
  revocationHandler,
  sha256,
  standingAccessPolicy,
  stripMountPrefix,
  validationHandler,
  verifiedChunks,
} from "../src/index.ts";
import type { RequestFacts, ValidationRequest } from "../src/index.ts";
import { ATTESTATION, NOW, SERVICE_TOKEN, VALIDATION_TOKEN, allow, allowingAuthority, authenticated, clock, config, fakeAuthority } from "./helpers.ts";

const encoder = new TextEncoder();
const toolsCall = encoder.encode('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{}}}');
const initialize = encoder.encode('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}');

function facts(body: Uint8Array = toolsCall, extra: Partial<RequestFacts> = {}): RequestFacts {
  return {
    method: "POST",
    target: "/mcp",
    headers: [["nebartva-request", ATTESTATION], ["content-type", "application/json"]],
    body,
    ...extra,
  };
}

test("stripMountPrefix implements the one routing rule", () => {
  const cases: Array<[string, string | undefined, string]> = [
    ["/ops/mcp", "/ops", "/mcp"],
    ["/ops/mcp/", "/ops", "/mcp/"],
    ["/ops/mcp", "/ops/", "/mcp"],
    ["/ops", "/ops", "/"],
    ["/opsmcp", "/ops", "/opsmcp"],
    ["/mcp", "/ops", "/mcp"],
    ["/mcp", "/", "/mcp"],
    ["/mcp", "", "/mcp"],
    ["/mcp", undefined, "/mcp"],
    ["/ops/mcp", "ops", "/mcp"],
    ["/", "/", "/"],
  ];
  for (const [path, prefix, want] of cases) assert.equal(stripMountPrefix(path, prefix), want, `${path} under ${String(prefix)}`);
});

test("facts under a mount prefix classify on the routing path and bind the target", async () => {
  const authority = allowingAuthority();
  const authorizer = new Authorizer(config(), { now: clock, transport: authority.transport });
  const mounted = facts(toolsCall, { target: "/ops/mcp?x=%2F", path: "/ops/mcp", mountPrefix: "/ops" });
  const verified = await authorizer.verify(mounted, { capability: { type: "example.read", payload: {} } });
  assert.equal(verified.kind, "authorization");
  assert.equal(authority.sent[0]!.json.observed_request.path_query, "/ops/mcp?x=%2F");
  const discovery = facts(initialize, { target: "/ops/mcp", path: "/ops/mcp", mountPrefix: "/ops" });
  const authenticatedVerified = await authorizer.verify(discovery, {});
  assert.equal(authenticatedVerified.kind, "authentication");
});

test("configuration secrets are redacted everywhere", () => {
  const value = config();
  for (const rendered of [JSON.stringify(value), String(value), inspect(value), inspect(value.serviceToken), `${value.validationToken}`]) {
    assert.ok(!rendered.includes(SERVICE_TOKEN) && !rendered.includes(VALIDATION_TOKEN), rendered);
  }
  assert.equal(value.serviceToken.reveal(), SERVICE_TOKEN);
  assert.ok(Object.isFrozen(value));
  try {
    loadConfig({ authority_url: "https://a.example", service_id: "x", service_token: SERVICE_TOKEN, validation_token: "short" });
    assert.fail("expected config_invalid");
  } catch (error) {
    assert.ok(error instanceof ResourceError && error.category === "config_invalid");
    assert.ok(!error.message.includes(SERVICE_TOKEN));
  }
});

test("token files are read from regular, non-empty files", () => {
  const directory = mkdtempSync(join(tmpdir(), "nebartva-resource-"));
  writeFileSync(join(directory, "service"), `${SERVICE_TOKEN}\r\n`);
  writeFileSync(join(directory, "empty"), "");
  mkdirSync(join(directory, "folder"));
  const base = { authority_url: "https://a.example", service_id: "x", validation_token: VALIDATION_TOKEN };
  assert.equal(loadConfig({ ...base, service_token_file: join(directory, "service") }).serviceToken.reveal(), SERVICE_TOKEN);
  for (const name of ["empty", "folder", "absent"]) {
    assert.throws(() => loadConfig({ ...base, service_token_file: join(directory, name) }), { category: "config_invalid" });
  }
});

test("the authority deadline is total and denies with 503", async () => {
  const authorizer = new Authorizer(config({ timeout: "50ms" }), { now: clock, transport: () => new Promise(() => {}) });
  const started = Date.now();
  await assert.rejects(authorizer.verify(facts()), { category: "authority_unavailable", status: 503 });
  assert.ok(Date.now() - started < 2000);
  const stalled = new Authorizer(config({ timeout: "50ms" }), {
    now: clock,
    transport: async () => ({ status: 200, body: new ReadableStream({ pull: () => new Promise(() => {}) }) }),
  });
  await assert.rejects(stalled.verify(facts()), { category: "authority_unavailable" });
});

test("transport failures, oversized streams, and clock failures deny", async () => {
  const failing = new Authorizer(config(), { now: clock, transport: async () => { throw new Error("boom"); } });
  await assert.rejects(failing.verify(facts()), { category: "authority_unavailable" });
  const big = new Authorizer(config(), {
    now: clock,
    transport: async () => ({
      status: 200,
      body: (async function* () {
        for (let i = 0; i < 70; i++) yield new Uint8Array(1024).fill(32);
      })(),
    }),
  });
  await assert.rejects(big.verify(facts()), { category: "authority_unavailable" });
  const { transport } = fakeAuthority(() => ({ body: allow({ scope: "session", expires_at: NOW + 60 }) }));
  const broken = new Authorizer(config(), { now: () => Number.NaN, transport });
  await assert.rejects(broken.verify(facts()), { category: "authority_unavailable" });
});

test("forced modes, capability override, and GET discovery", async () => {
  const { sent, transport } = allowingAuthority();
  const authorizer = new Authorizer(config(), { now: clock, transport });
  assert.equal((await authorizer.verify(facts(toolsCall), { discovery: "authenticate" })).kind, "authentication");
  assert.equal((await authorizer.verify(facts(initialize), { discovery: "authorize" })).kind, "authorization");
  assert.equal((await authorizer.authorize(facts(initialize))).kind, "authorization");
  assert.equal((await authorizer.authenticate(facts(toolsCall))).kind, "authentication");
  const get = facts(new Uint8Array(0), { method: "GET" });
  delete get.body;
  assert.equal((await authorizer.verify(get)).kind, "authorization");
  assert.equal((await authorizer.verify(get, { discoveryOptions: { getIsDiscovery: true } })).kind, "authentication");
  assert.deepEqual(
    sent.map((request) => request.url.split("/v1/")[1]),
    ["request-authenticate", "request-authorize", "request-authorize", "request-authenticate", "request-authorize", "request-authenticate"],
  );
  const precomputed = facts(initialize);
  delete precomputed.body;
  precomputed.bodySha256 = sha256(initialize);
  assert.equal((await authorizer.verify(precomputed)).kind, "authorization", "a precomputed digest never takes the discovery path");
});

test("coverage detail and denial hints", async () => {
  const covered = fakeAuthority(() => ({ body: allow({ covered_by: "agent", standing: true, overridden: false }) }));
  const authorizer = new Authorizer(config(), { now: clock, transport: covered.transport });
  const result = await authorizer.authorize(facts(), { responseDetail: "coverage" });
  assert.deepEqual(result.coverage, { coveredBy: "agent", standing: true, overridden: false });
  assert.equal((await authorizer.authorize(facts())).coverage, undefined);
  const malformed = fakeAuthority(() => ({ body: allow({ covered_by: "global" }) }));
  await assert.rejects(new Authorizer(config(), { now: clock, transport: malformed.transport }).authorize(facts(), { responseDetail: "coverage" }), {
    category: "authority_unavailable",
  });
  const denied = fakeAuthority(() => ({
    body: { version: "nebartva.request-authorization.v1", allowed: false, expires_at: null, reason: "no_matching_grant", retry: false },
  }));
  const capability = { type: "example.restart", payload: { container: "web" } };
  try {
    await new Authorizer(config(), { now: clock, transport: denied.transport }).authorize(facts(), { capability });
    assert.fail("expected a denial");
  } catch (error) {
    assert.ok(error instanceof ResourceError);
    assert.deepEqual(error.toJSON(), {
      error: "grant_required",
      service: "example",
      type: "example.restart",
      payload: { container: "web" },
      reason: "no_matching_grant",
    });
    assert.deepEqual(JSON.parse(renderJsonError(error, {}).body), error.toJSON());
    const rendered = jsonRpcErrorRenderer()(error, { call: { id: 7, method: "tools/call" } });
    assert.equal(rendered.status, 403);
    assert.deepEqual(JSON.parse(rendered.body), { jsonrpc: "2.0", id: 7, error: { code: -32001, message: "grant_required", data: error.toJSON() } });
  }
  const policy = fakeAuthority(() => ({ body: allow() }));
  await assert.rejects(
    new Authorizer(config(), { now: clock, transport: policy.transport }).authorize(facts(), { policy: { refuseStanding: true } }),
    (error: unknown) => error instanceof ResourceError && error.status === 403 && error.reason === "standing_refused",
  );
});

test("grant status reads", async () => {
  const { sent, transport } = fakeAuthority((request) => {
    if (request.url.endsWith("/missing")) return { status: 404, body: { error: { code: "grant_not_found" } } };
    if (request.url.endsWith("/odd")) return { body: { grant_id: "odd", active: "yes", expires_at: null, revoked_at: null } };
    return { body: { grant_id: "g/1", active: true, expires_at: NOW + 60, revoked_at: null } };
  });
  const authorizer = new Authorizer(config(), { now: clock, transport });
  assert.deepEqual(await authorizer.grantStatus("g/1"), { grantId: "g/1", active: true, expiresAt: NOW + 60, revokedAt: null });
  assert.equal(sent[0]!.url, "https://nebartva.example/v1/grants/g%2F1");
  assert.equal(sent[0]!.method, "GET");
  assert.equal(sent[0]!.headers.authorization, `Bearer ${SERVICE_TOKEN}`);
  await assert.rejects(authorizer.grantStatus("missing"), { category: "grant_not_found", status: 404 });
  await assert.rejects(authorizer.grantStatus("odd"), { category: "authority_unavailable" });
});

test("authentication answers expose the principal", async () => {
  const relayed = fakeAuthority(() => ({ body: authenticated({ principal: { ...authenticated().principal as object, relay_id: "ilekun" } }) }));
  const result = await new Authorizer(config(), { now: clock, transport: relayed.transport }).verify(facts(initialize));
  assert.deepEqual(result.principal, { agentId: "agent-a", runtimeId: "agent-runtime", sessionFingerprint: "synthetic-session-fingerprint", relayId: "ilekun" });
});

test("the digest verifier withholds the final chunk on a mismatch", async () => {
  const chunks = [encoder.encode("hello "), encoder.encode("world")];
  const source = async function* () {
    yield* chunks;
  };
  const received: string[] = [];
  for await (const chunk of verifiedChunks(source(), sha256(encoder.encode("hello world")))) received.push(new TextDecoder().decode(chunk));
  assert.deepEqual(received, ["hello ", "world"]);
  const partial: string[] = [];
  await assert.rejects(async () => {
    for await (const chunk of verifiedChunks(source(), sha256(encoder.encode("hello there")))) partial.push(new TextDecoder().decode(chunk));
  }, { category: "body_digest_mismatch", status: 400 });
  assert.deepEqual(partial, ["hello "]);
  await assert.rejects(async () => {
    for await (const _ of verifiedChunks(source(), sha256(encoder.encode("hello world")), { limit: 8 })) void _;
  }, { category: "request_too_large" });
});

test("strict JSON rejects duplicates and keeps __proto__ as data", () => {
  assert.throws(() => parseStrictJson('{"a":{"b":1,"b":2}}'), SyntaxError);
  assert.throws(() => parseStrictJson("[1,]"), SyntaxError);
  assert.throws(() => parseStrictJson("01"), SyntaxError);
  assert.throws(() => parseStrictJson("[".repeat(600) + "]".repeat(600)), SyntaxError);
  const value = parseStrictJson('{"__proto__":{"polluted":true}}') as Record<string, unknown>;
  assert.equal(Object.getPrototypeOf(value), Object.prototype);
  assert.deepEqual(Object.keys(value), ["__proto__"]);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
  assert.deepEqual(parseStrictJson(' {"s":"\\u00e9\\n","n":-1.5e2,"t":[true,false,null]} '), { s: "é\n", n: -150, t: [true, false, null] });
});

const request = (body: unknown, headers: Array<[string, string]> = [["authorization", `Bearer ${VALIDATION_TOKEN}`]]) => ({
  method: "POST",
  headers,
  body: JSON.stringify(body),
});
const validRequest = {
  agent_id: "agent-a",
  session_fingerprint: "synthetic-session-fingerprint",
  type: "example.restart",
  payload: { container: "web" },
  requested: { scope: "session", standing: false, ttl_seconds: 900 },
};

test("validation handler order and failures", async () => {
  const handler = validationHandler(config(), standingAccessPolicy("example", "Use example."));
  assert.equal((await handler({ method: "GET", headers: [], body: null })).status, 405);
  assert.equal((await handler(request(validRequest, []))).status, 401);
  assert.equal((await handler({ ...request(validRequest), body: "x".repeat(64 * 1024 + 1) })).status, 413);
  assert.deepEqual(JSON.parse((await handler(request([]))).body!), { valid: false, rejection_code: "request_invalid" });
  const buggy = validationHandler(config(), () => ({ accept: { canonicalType: "", canonicalPayload: {}, display: { title: "t", summary: "s" } } }));
  const response = await buggy(request(validRequest));
  assert.deepEqual([response.status, JSON.parse(response.body!)], [500, { error: "validation_response_invalid" }]);
  const throwing = validationHandler(config(), () => {
    throw new Error("live state unavailable");
  });
  assert.equal((await throwing(request(validRequest))).status, 503);
});

test("grant table policy", async () => {
  const policy = grantTablePolicy({
    "example.restart": {
      payload: (payload) => {
        const container = (payload as { container?: unknown }).container;
        if (container === "db") return new ValidationRejection("capability_invalid");
        return typeof container === "string" ? { resource: "example", container } : undefined;
      },
      title: (payload) => `Restart ${(payload as { container: string }).container}`,
      summary: "Restart one container.",
      scopes: ["session"],
      maxTtlSeconds: 3600,
      approvalOptions: [
        { label: "15 minutes", scope: "session", standing: false, ttlSeconds: 900 },
        { label: "1 hour", scope: "session", standing: false, ttlSeconds: 3600 },
      ],
    },
    "example.read": { payload: { resource: "example" }, title: "Read", summary: "Read example.", standing: true },
  });
  const decode = (overrides: Partial<ValidationRequest>): ValidationRequest => ({
    agentId: "agent-a",
    sessionFingerprint: "f",
    type: "example.restart",
    payload: { container: "web" },
    requested: { scope: "session", standing: false, ttlSeconds: 900 },
    ...overrides,
  });
  assert.deepEqual(await policy(decode({})), {
    accept: {
      canonicalType: "example.restart",
      canonicalPayload: { resource: "example", container: "web" },
      display: { title: "Restart web", summary: "Restart one container." },
      approvalOptions: [{ label: "1 hour", scope: "session", standing: false, ttlSeconds: 3600 }],
    },
  });
  assert.deepEqual(await policy(decode({ type: "example.other" })), { reject: { code: "capability_invalid" } });
  assert.deepEqual(await policy(decode({ payload: {} })), { reject: { code: "capability_invalid" } });
  assert.deepEqual(await policy(decode({ payload: { container: "db" } })), { reject: { code: "capability_invalid" } });
  assert.deepEqual(await policy(decode({ requested: { scope: "agent", standing: false, ttlSeconds: 60 } })), { reject: { code: "scope_unsupported" } });
  assert.deepEqual(await policy(decode({ requested: { scope: "session", standing: false, ttlSeconds: 7200 } })), {
    reject: { code: "ttl_out_of_range", maxTtlSeconds: 3600 },
  });
  const read = { type: "example.read", payload: { resource: "example" } };
  assert.deepEqual(await policy(decode({ ...read, requested: { scope: "agent", standing: false, ttlSeconds: 60 } })), { reject: { code: "request_invalid" } });
  assert.equal("accept" in (await policy(decode({ ...read, requested: { scope: "agent", standing: true } }))), true);
  assert.deepEqual(await policy(decode({ requested: { scope: "session", standing: true } })), { reject: { code: "standing_unsupported" } });
  const handler = validationHandler(config(), policy);
  const answer = JSON.parse((await handler(request(validRequest))).body!);
  assert.deepEqual(answer.approval_options, [{ label: "1 hour", scope: "session", standing: false, ttl_seconds: 3600 }]);
  assert.deepEqual(answer.requested_option, validRequest.requested);
});

test("revocation handler method and hook failures", async () => {
  const handler = revocationHandler(config(), () => {
    throw new Error("store down");
  });
  assert.equal((await handler({ method: "PUT", headers: [], body: null })).status, 405);
  const response = await handler(request({ grant_id: "g" }));
  assert.deepEqual([response.status, JSON.parse(response.body!)], [503, { error: "revocation_unavailable" }]);
  assert.equal((await revocationHandler(config())(request({ grant_id: "g" }))).status, 204);
});

test("a configured default capability keeps discovery", async () => {
  const { sent, transport } = allowingAuthority();
  const notes = { type: "notes.read", payload: { resource: "notes" } };
  const authorizer = new Authorizer(config({ service_id: "shared-notes" }), { now: clock, transport, defaultCapability: notes });
  assert.equal((await authorizer.verify(facts(initialize))).kind, "authentication");
  const result = await authorizer.verify(facts(toolsCall));
  assert.equal(result.kind, "authorization");
  assert.deepEqual(sent[1]!.json.capability, { ...notes, scope: "session" });
});

test("a binding the authority would refuse is 400 before any authority call", async () => {
  const { sent, transport } = allowingAuthority();
  const authorizer = new Authorizer(config(), { now: clock, transport });
  const bad: Array<Partial<RequestFacts>> = [
    { method: "post" },
    { method: "VERYLONGMETHODNAME" },
    { target: "mcp" },
    { target: "/a b" },
    { target: "/a#b" },
    { target: "/a%zz" },
    { target: "/caf\u00e9" },
    { target: `/${"a".repeat(4096)}` },
    { headers: [["nebartva-request", ATTESTATION], ["content-type", "x".repeat(513)]] },
    { headers: [["nebartva-request", ATTESTATION], ["idempotency-key", "k".repeat(257)]] },
    { bodySha256: "not-a-digest" },
  ];
  for (const extra of bad) {
    const candidate = { ...facts(), ...extra };
    if (extra.bodySha256 !== undefined) delete candidate.body;
    await assert.rejects(authorizer.verify(candidate), { category: "request_invalid", status: 400 }, JSON.stringify(extra).slice(0, 80));
  }
  assert.equal(sent.length, 0);
  await authorizer.verify({ ...facts(), target: "/files/a%20b%2Fc.txt?q=caf%C3%A9&x=a+b" });
  assert.equal(sent.length, 1);
});
