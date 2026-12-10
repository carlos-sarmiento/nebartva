/**
 * Runs the shared behavior scenarios (contracts/file-transfers/fixtures/
 * behavior.json) against this package's real MCP adapter (McpServer over an
 * in-memory transport), Hono routes, and store hooks, with a fake authority
 * and a frozen clock. Synthetic validation fixtures, not system tests.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono } from "hono";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { TransferStore, TransferFailure } from "../src/index.ts";
import type { RequestBinding } from "../src/store.ts";
import { capabilities, registerHono, registerMCP } from "../src/adapters.ts";

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any
const document: Json = JSON.parse(
  readFileSync(new URL("../../../contracts/file-transfers/fixtures/behavior.json", import.meta.url), "utf8"),
);
const ACTIONS = ["tool", "http", "export", "consume", "reconcile"];

function generated(n: number, offset = 0): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i + offset) % 256;
  return out;
}
function bodyOf(spec: Json): Uint8Array {
  if (typeof spec.utf8 === "string") return new TextEncoder().encode(spec.utf8);
  return generated(spec.generate, spec.offset ?? 0);
}
function digest(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("base64url");
}
function envelope(error: unknown): Json {
  const failure =
    error instanceof TransferFailure ? error : new TransferFailure("unavailable", "Unavailable");
  return failure.envelope();
}

async function createStore(
  service: Json,
  directory: string,
  now: () => number,
  authorize: (request: Json, requirement: Json, binding?: RequestBinding) => Promise<Json>,
): Promise<TransferStore<Json>> {
  const limits = service.limits ?? {};
  return TransferStore.create<Json>({
    directory,
    serviceId: service.service_id,
    origin: service.origin,
    access: service.access,
    now,
    limits: {
      ...(limits.max_file_bytes !== undefined ? { maxFileBytes: limits.max_file_bytes } : {}),
      ...(limits.max_reserved_bytes !== undefined ? { globalReservedBytes: limits.max_reserved_bytes } : {}),
      ...(limits.max_session_bytes !== undefined ? { sessionReservedBytes: limits.max_session_bytes } : {}),
      ...(limits.max_handles !== undefined ? { globalHandles: limits.max_handles } : {}),
      ...(limits.max_session_handles !== undefined ? { sessionHandles: limits.max_session_handles } : {}),
    },
    operations: service.operations.map((op: Json) => ({
      id: op.id,
      upload: op.upload,
      download: op.download,
      maxFileBytes: service.operation_max_file_bytes,
      contextSchema: service.context_schema,
      resolve(context: Json) {
        if (JSON.stringify(context) !== JSON.stringify(service.accepted_context))
          throw new TransferFailure("invalid_argument", "Context is not the fixture account");
        return { context: { ...service.accepted_context }, authorization: { ...service.authorization[op.id] } };
      },
    })),
    authority: { authorize },
  });
}
/** The compared tool fields, by name; an absent readOnlyHint is false and a top-level $schema is ignored. */
function normalizeTools(tools: Json[]): Json[] {
  return tools
    .map((tool) => {
      const { $schema: ignored, ...schema } = tool.inputSchema ?? {};
      void ignored;
      return {
        name: tool.name,
        description: tool.description,
        inputSchema: schema,
        annotations: { readOnlyHint: false, ...(tool.annotations ?? {}) },
        _meta: tool._meta,
      };
    })
    .sort((a, b) => (a.name < b.name ? -1 : 1));
}
async function runCase(testCase: Json): Promise<void> {
  const first = testCase.steps[0];
  if ("construct" in first) {
    let store: TransferStore<Json> | undefined;
    const directory = await mkdtemp(join(tmpdir(), "nebartva-behavior-"));
    try {
      store = await createStore({ ...document.service, ...first.construct }, join(directory, "staging"), () => 0, async () => {
        throw new Error("unused");
      });
      assert.equal(first.expect.ok, true, testCase.name);
    } catch (error) {
      if (error instanceof assert.AssertionError) throw error;
      assert.equal(first.expect.ok, false, `${testCase.name}: ${String(error)}`);
    } finally {
      await store?.close();
      await rm(directory, { recursive: true, force: true });
    }
    return;
  }
  const service = { ...document.service, ...(testCase.service ?? {}) };
  let now = document.now * 1000;
  let authority: Json = { ...document.default_authority };
  let calls: Json[] = [];
  const saved = new Map<string, string>();
  let started = 0;
  const arrivals: Array<() => void> = [];
  let release = () => {};
  const hold = new Promise<void>((resolve) => (release = resolve));
  const directory = await mkdtemp(join(tmpdir(), "nebartva-behavior-"));
  const store = await createStore(service, join(directory, "staging"), () => now, async (_request: Json, requirement: Json, binding?: RequestBinding) => {
    const call: Json = { requirement };
    if (binding) {
      call.binding = {
        method: binding.method,
        path_query: binding.path_query,
        content_type: binding.content_type,
        body_sha256: binding.body_sha256,
        ...(binding.idempotency_key !== undefined ? { idempotency_key: binding.idempotency_key } : {}),
      };
    }
    calls.push(call);
    if (authority.result === "deny") throw new TransferFailure("permission_denied", "denied");
    if (authority.result === "unauthenticated") throw new TransferFailure("unauthenticated", "fixture");
    if (authority.result === "fail") throw new Error("fixture authority diagnostics");
    return {
      agentId: authority.agent,
      sessionFingerprint: authority.session,
      grantExpiresAt: authority.grant_expires_in === null ? null : Math.floor(now / 1000) + authority.grant_expires_in,
    };
  });
  const app = new Hono();
  registerHono(app, store, {
    request: () => ({}),
    pathQuery: (c) => {
      const url = new URL(c.req.url);
      return url.pathname + url.search;
    },
  });
  const server = new McpServer({ name: "fixture", version: "1" });
  registerMCP(server, store, { request: () => ({}) });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const client = new Client({ name: "fixture-client", version: "1" });
  await client.connect(clientTransport);
  const substitute = (value: Json): Json => {
    if (typeof value === "string") {
      for (const [name, id] of saved) value = value.split(`{${name}}`).join(id);
      return value;
    }
    if (Array.isArray(value)) return value.map(substitute);
    if (value && typeof value === "object")
      return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, substitute(v)]));
    return value;
  };
  const save = (step: Json, value: Json) => {
    if (!step.save) return;
    assert.ok(value?.transfer_id, `no transfer to save from ${JSON.stringify(value)}`);
    saved.set(step.save, value.transfer_id);
  };
  try {
    for (const [index, step] of testCase.steps.entries()) {
      const label = `${testCase.name} step ${index}`;
      if (ACTIONS.some((action) => action in step)) calls = [];
      const expect = step.expect ?? {};
      if ("authority" in step) authority = { ...step.authority };
      else if ("advance" in step) now += step.advance * 1000;
      else if ("authority_calls" in step) assert.deepEqual(calls, substitute(step.authority_calls), label);
      else if ("capability" in step) assert.deepEqual(capabilities(store), expect, label);
      else if ("usage" in step) {
        const listed: Json = await client.listResources();
        const resource = listed.resources.find((r: Json) => r.uri === expect.uri);
        assert.deepEqual([resource?.name, resource?.mimeType], [expect.name, expect.mime_type], label);
        const read: Json = await client.readResource({ uri: expect.uri });
        assert.equal(read.contents.length, 1, label);
        assert.equal(read.contents[0].text, expect.text, label);
        assert.equal(read.contents[0].mimeType, expect.mime_type, label);
      } else if ("list_tools" in step) {
        const listed: Json = await client.listTools();
        assert.deepEqual(normalizeTools(listed.tools), normalizeTools(expect.tools), label);
      }
      else if ("tool" in step) {
        const result: Json = await client.callTool({ name: step.tool, arguments: substitute(step.arguments) });
        if ("error" in expect) {
          assert.equal(result.isError, true, `${label}: ${JSON.stringify(result)}`);
          assert.deepEqual(result.structuredContent, substitute(expect.error), label);
        } else {
          assert.ok(!result.isError, `${label}: ${JSON.stringify(result)}`);
          save(step, result.structuredContent);
          if ("result" in expect) assert.deepEqual(result.structuredContent, substitute(expect.result), label);
        }
      } else if ("http" in step) {
        const spec = step.http;
        const headers = new Headers();
        const remove = new Set((spec.remove_headers ?? []).map((name: string) => name.toLowerCase()));
        const add = spec.add_headers ?? {};
        const added = new Set(Object.keys(add).map((name) => name.toLowerCase()));
        for (const [name, value] of spec.headers ?? document.default_headers)
          if (!remove.has(name.toLowerCase()) && !added.has(name.toLowerCase())) headers.append(name, value);
        for (const [name, value] of Object.entries(add)) headers.set(name, value as string);
        const init: RequestInit = { method: spec.method, headers };
        if ("body" in spec) init.body = bodyOf(spec.body) as BodyInit;
        const response = await app.request(`https://files.example.test${substitute(spec.path)}`, init);
        const bytes = new Uint8Array(await response.arrayBuffer());
        assert.equal(response.status, step.expect.status, `${label}: ${new TextDecoder().decode(bytes).slice(0, 300)}`);
        for (const [name, value] of Object.entries(step.expect.headers ?? {}))
          assert.equal(response.headers.get(name), value, `${label}: header ${name}`);
        if ("json" in step.expect)
          assert.deepEqual(JSON.parse(new TextDecoder().decode(bytes)), substitute(step.expect.json), label);
        if ("body" in step.expect) assert.deepEqual(bytes, bodyOf(step.expect.body), label);
      } else if ("export" in step) {
        const spec = step.export;
        try {
          const descriptor = await store.prepareDownload(
            {},
            {
              operation: "fixture.export",
              context: spec.context ?? service.accepted_context,
              filename: service.export.filename,
              mimeType: service.export.mime_type,
            },
            async function* () {
              if (spec.hold) {
                await hold;
                throw new Error("held");
              }
              if (spec.fail) throw new Error("fixture producer failure");
              if (spec.barrier) {
                // Count this producer as started and wait for all of them, so
                // serialized producers never pass.
                started += 1;
                for (const wake of arrivals.splice(0)) wake();
                const deadline = Date.now() + 10_000;
                while (started < spec.barrier) {
                  if (Date.now() > deadline) throw new Error("producers did not run concurrently");
                  await new Promise<void>((resolve) => {
                    arrivals.push(resolve);
                    setTimeout(resolve, 50);
                  });
                }
              }
              yield generated(spec.size);
            },
          );
          save(step, descriptor);
          assert.ok(!("error" in expect), `${label}: expected an error`);
          if ("result" in expect) assert.deepEqual(descriptor, substitute(expect.result), label);
        } catch (error) {
          if (error instanceof assert.AssertionError) throw error;
          assert.ok("error" in expect, `${label}: unexpected ${JSON.stringify(envelope(error))}`);
          assert.deepEqual(envelope(error), expect.error, label);
        }
      } else if ("settle" in step) {
        for (let attempt = 0; ; attempt++) {
          let pending = false;
          for (const id of saved.values()) {
            try {
              const access = { agentId: "agent-a", sessionFingerprint: "session-a" };
              void access;
              pending ||= (await store.status({}, id)).status === "preparing";
            } catch {
              /* not visible to the default caller */
            }
          }
          if (!pending) break;
          assert.ok(attempt < 2000, "download preparation did not settle");
          await new Promise((resolve) => setTimeout(resolve, 5));
        }
      } else if ("consume" in step) {
        const spec = step.consume;
        const id = spec.transfer ? saved.get(spec.transfer)! : spec.transfer_id;
        let read: Json;
        try {
          await store.consumeUpload({}, id, "fixture.import", spec.context ?? service.accepted_context, async (reader) => {
            const parts: Uint8Array[] = [];
            for await (const part of reader.open()) parts.push(part);
            const bytes = Buffer.concat(parts);
            read = { size_bytes: bytes.length, sha256: digest(bytes) };
            return { outcome: spec.outcome } as Json;
          });
          assert.ok(!("error" in expect), `${label}: expected an error`);
          if ("read" in expect) assert.deepEqual(read, expect.read, label);
        } catch (error) {
          if (error instanceof assert.AssertionError) throw error;
          assert.ok("error" in expect, `${label}: unexpected ${JSON.stringify(envelope(error))}`);
          assert.deepEqual(envelope(error), expect.error, label);
        }
      } else if ("reconcile" in step) {
        const spec = step.reconcile;
        try {
          await store.reconcileUpload({}, saved.get(spec.transfer)!, "fixture.import", service.accepted_context, {
            outcome: spec.outcome,
          } as Json);
          assert.ok(!("error" in expect), `${label}: expected an error`);
        } catch (error) {
          if (error instanceof assert.AssertionError) throw error;
          assert.ok("error" in expect, `${label}: unexpected ${JSON.stringify(envelope(error))}`);
          assert.deepEqual(envelope(error), expect.error, label);
        }
      } else assert.fail(`${label}: unknown step ${JSON.stringify(step)}`);
    }
  } finally {
    release();
    await client.close();
    await store.close();
    await rm(directory, { recursive: true, force: true });
  }
}

for (const testCase of document.cases) test(`behavior: ${testCase.name}`, () => runCase(testCase));
