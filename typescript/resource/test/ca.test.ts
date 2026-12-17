// A TLS authority behind a private CA: ca_file adds its root, the CA
// transport verifies it, and redirects are returned, never followed. This is
// a local fake authority (validation), not the deployed authority.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import type { Server } from "node:https";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { Authorizer, ResourceConfig, trustTransport } from "../src/index.ts";
import { ATTESTATION } from "./helpers.ts";

const cert = readFileSync(new URL("./fixtures/localhost-cert.pem", import.meta.url), "utf8");
const key = readFileSync(new URL("./fixtures/localhost-key.pem", import.meta.url), "utf8");
let server: Server;
let origin = "";
let redirect = false;

before(async () => {
  server = createServer({ cert, key }, (request, response) => {
    if (redirect) {
      response.writeHead(302, { location: "https://elsewhere.example/" });
      response.end();
      return;
    }
    let body = "";
    request.on("data", (chunk) => (body += chunk));
    request.on("end", () => {
      assert.equal(request.headers.authorization, "Bearer synthetic-service-token-000000000000000");
      assert.equal(JSON.parse(body).include_principal, true);
      response.writeHead(200, { "content-type": "application/json" });
      response.end(
        JSON.stringify({
          version: "nebartva.request-authorization.v1",
          allowed: true,
          grant_id: "synthetic-grant",
          scope: "agent",
          expires_at: null,
          retry: false,
          principal: { agent_id: "agent-a", runtime_id: "agent-runtime", session_fingerprint: "f" },
        }),
      );
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `https://localhost:${(server.address() as AddressInfo).port}`;
});

after(() => server.close());

function configWith(caPem?: string): ResourceConfig {
  return new ResourceConfig({
    authorityUrl: origin,
    serviceId: "example",
    serviceToken: "synthetic-service-token-000000000000000",
    validationToken: "synthetic-validation-token-0000000000000",
    timeoutMs: 5000,
    ...(caPem !== undefined ? { caFile: "/ca.pem", caPem } : {}),
  });
}

const facts = {
  method: "POST",
  target: "/data",
  headers: [["nebartva-request", ATTESTATION]] as [string, string][],
  body: new TextEncoder().encode("{}"),
};

test("the CA transport trusts ca_file and verifies the authority", async () => {
  redirect = false;
  const verified = await new Authorizer(configWith(cert)).authorize(facts);
  assert.equal(verified.agentId, "agent-a");
});

test("without ca_file the private CA is not trusted", async () => {
  redirect = false;
  await assert.rejects(new Authorizer(configWith()).authorize(facts), { category: "authority_unavailable" });
  await assert.rejects(new Authorizer(configWith(), { transport: trustTransport() }).authorize(facts), { category: "authority_unavailable" });
});

test("the CA transport returns redirects instead of following them", async () => {
  redirect = true;
  await assert.rejects(new Authorizer(configWith(cert)).authorize(facts), { category: "authority_unavailable" });
  const response = await trustTransport(cert)({ method: "GET", url: `${origin}/`, headers: {}, signal: AbortSignal.timeout(5000) });
  assert.equal(response.status, 302);
});

test("the CA transport is HTTPS only", async () => {
  await assert.rejects(trustTransport(cert)({ method: "GET", url: "http://localhost/", headers: {}, signal: AbortSignal.timeout(5000) }));
});
