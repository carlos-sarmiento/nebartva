/**
 * Runs the shared resource conformance vectors (conformance/resource/)
 * against this package's real code paths. The authority is replaced by an
 * in-process transport that records the outgoing request: this validates
 * request construction and answer handling only; it does not exercise a real
 * authority.
 */
import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import {
  Authorizer,
  ResourceError,
  buildValidationAnswer,
  checkCallback,
  grantTablePolicy,
  jsonRpcErrorRenderer,
  parseJsonRpc,
  renderJsonError,
  ValidationRejection,
  isDiscovery,
  loadConfig,
  parseDuration,
  parsePrincipal,
  revocationHandler,
  routingPath,
  standingAccessPolicy,
  stripMountPrefix,
  TRUST_ROOTS_PEM,
  TRUST_ROOTS_VERSION,
  validationHandler,
  verifiedChunks,
  verifiedStream,
} from "../src/index.ts";
import type {
  ApprovalOption,
  Authorization,
  CallbackResponse,
  Capability,
  GrantOption,
  GrantPolicy,
  Principal,
  RequestFacts,
  RevocationNotice,
  ValidationResult,
  Verified,
  VerifyOptions,
} from "../src/index.ts";
import type { TransportRequest } from "../src/transport.ts";

const VECTORS = new URL("../../../conformance/resource/", import.meta.url);
const SUITE = "nebartva.resource-conformance.v1";
const KNOWN_FEATURES = new Set([
  "body_digest_override",
  "default_capability",
  "explicit_attestation",
  "other_credentials",
  "renderers",
  "trust_roots",
  "authority_transport",
  "ca_file",
  "capability_override",
  "coverage_detail",
  "decision_policy",
  "discovery_options",
  "grant_status",
  "grant_table_policy",
  "principal_on_denial",
  "request_channel",
  "revocation",
  "session_id",
  "strict_json",
  "token_charset",
  "token_files",
  "validation_response_builder",
]);
/** Every optional feature; a skip fails the run (see the `after` hook). */
const SUPPORTED = KNOWN_FEATURES;
const DEFAULT_CONFIG = {
  authority_url: "https://nebartva.example",
  service_id: "example",
  service_token: "synthetic-service-token-000000000000000",
  validation_token: "synthetic-validation-token-0000000000000",
  timeout: "5s",
};
const tally = { run: 0, skipped: 0 };
const skippedFeatures = new Map<string, number>();

type Json = any;
interface Case {
  name: string;
  requires?: string[];
  options?: Json;
  input: Json;
  expect: Json;
}
interface VectorFile {
  suite: string;
  kind: string;
  defaults?: Json;
  cases: Case[];
}

function load(name: string): VectorFile {
  const document = JSON.parse(readFileSync(new URL(name, VECTORS), "utf8")) as VectorFile;
  assert.equal(document.suite, SUITE, name);
  return document;
}

/** Register one node:test per supported case; count and report skips. */
function cases(name: string, run: (testCase: Case, defaults: Json) => void | Promise<void>): void {
  const document = load(name);
  for (const testCase of document.cases) {
    const requires = testCase.requires ?? [];
    for (const feature of requires) assert.ok(KNOWN_FEATURES.has(feature), `${name}:${testCase.name} unknown feature ${feature}`);
    const missing = requires.filter((feature) => !SUPPORTED.has(feature));
    if (missing.length > 0) {
      tally.skipped++;
      for (const feature of missing) skippedFeatures.set(feature, (skippedFeatures.get(feature) ?? 0) + 1);
      test(`${document.kind}: ${testCase.name}`, { skip: `requires ${missing.join(", ")}` }, () => {});
      continue;
    }
    tally.run++;
    test(`${document.kind}: ${testCase.name}`, () => run(testCase, document.defaults ?? {}));
  }
}

function bodyBytes(value: Json): Uint8Array | undefined {
  if (!value) return undefined;
  if (typeof value.utf8 === "string") return new TextEncoder().encode(value.utf8);
  return new Uint8Array(Buffer.from(value.base64url, "base64url"));
}

function factsFor(request: Json): RequestFacts {
  const facts: RequestFacts = {
    method: request.method ?? "POST",
    target: request.target ?? request.path ?? "/",
    headers: (request.headers ?? []).map(([name, value]: [string, string]) => [name, value] as const),
  };
  if (request.path !== undefined) facts.path = request.path;
  if (request.mount_prefix !== undefined) facts.mountPrefix = request.mount_prefix;
  const body = bodyBytes(request.body);
  if (body !== undefined && body.length > 0) facts.body = body;
  if (request.body_sha256 !== undefined) facts.bodySha256 = request.body_sha256;
  return facts;
}

function responseText(response: Json): string {
  let text: string = response.body_text ?? JSON.stringify(response.body);
  if (response.pad_to_bytes !== undefined) {
    const size = Buffer.byteLength(text);
    assert.ok(size <= response.pad_to_bytes);
    text += " ".repeat(response.pad_to_bytes - size);
  }
  return text;
}

function configFor(overrides: Json = {}) {
  return loadConfig({ ...DEFAULT_CONFIG, ...overrides });
}

function capabilityFrom(value: Json): Capability {
  const capability: Capability = { type: value.type, payload: value.payload };
  if (value.allow_target_subset) capability.allowTargetSubset = true;
  if (value.allow_field_subset) capability.allowFieldSubset = true;
  return capability;
}

function optionsFrom(value: Json = {}): VerifyOptions {
  const options: VerifyOptions = {};
  if (value.capability) options.capability = capabilityFrom(value.capability);
  if (value.include_request_channel) options.includeRequestChannel = true;
  if (value.include_session_id) options.includeSessionId = true;
  if (value.attestation !== undefined) options.attestation = value.attestation;
  if (value.reject_other_credentials) options.rejectOtherCredentials = true;
  if (value.include_principal_on_denial) options.includePrincipalOnDenial = true;
  if (value.response_detail) options.responseDetail = value.response_detail;
  if (value.policy) {
    options.policy = {};
    if (value.policy.require_session_scope !== undefined) options.policy.requireSessionScope = value.policy.require_session_scope;
    if (value.policy.max_remaining_ttl_seconds !== undefined) options.policy.maxRemainingTtlSeconds = value.policy.max_remaining_ttl_seconds;
    if (value.policy.refuse_standing !== undefined) options.policy.refuseStanding = value.policy.refuse_standing;
  }
  if (value.discovery_options) options.discoveryOptions = discoveryFrom(value.discovery_options);
  return options;
}

function discoveryFrom(value: Json = {}) {
  const options: { paths?: string[]; extraMethods?: string[]; getIsDiscovery?: boolean } = {};
  if (value.paths) options.paths = value.paths;
  if (value.extra_methods) options.extraMethods = value.extra_methods;
  if (value.get_is_discovery !== undefined) options.getIsDiscovery = value.get_is_discovery;
  return options;
}

interface Outcome {
  verified?: Verified;
  error?: { status?: number; category: string; principal?: Json };
  resourceError?: ResourceError;
  usage?: boolean;
  sent: TransportRequest[];
}

/** The error as a vector compares it; reason and body only when the vector names them. */
function errorFor(outcome: Outcome, expected: Json): Json {
  if (!outcome.resourceError) return outcome.error;
  const value: Json = { ...outcome.error };
  if (Object.hasOwn(expected, "reason")) value.reason = outcome.resourceError.reason ?? null;
  if (Object.hasOwn(expected, "body")) value.body = outcome.resourceError.toJSON();
  return value;
}

async function verifyWith(
  config: ReturnType<typeof loadConfig>,
  facts: RequestFacts,
  authority: Json | null,
  now: number,
  options: VerifyOptions = {},
  authorizerOptions: Json = {},
  call: string = "verify",
): Promise<Outcome> {
  const sent: TransportRequest[] = [];
  try {
    const authorizer = new Authorizer(config, {
      now: () => now * 1000,
      transport: async (request) => {
        sent.push(request);
        assert.ok(authority, "the authority must not be called");
        return { status: authority.status, body: new TextEncoder().encode(responseText(authority)) };
      },
      ...(authorizerOptions.default_capability ? { defaultCapability: capabilityFrom(authorizerOptions.default_capability) } : {}),
    });
    const { discoveryOptions: _discovery, discovery: _mode, ...direct } = options;
    const verified =
      call === "authorize"
        ? await authorizer.authorize(facts, direct)
        : call === "authenticate"
          ? await authorizer.authenticate(facts, direct)
          : await authorizer.verify(facts, options);
    return { verified, sent };
  } catch (error) {
    if (error instanceof TypeError) return { usage: true, sent };
    assert.ok(error instanceof ResourceError, String(error));
    const failure: Outcome["error"] = { status: error.status!, category: error.category };
    if (error.principal !== undefined) failure!.principal = wirePrincipal(error.principal);
    return { error: failure, resourceError: error, sent };
  }
}

function wirePrincipal(principal: Principal): Json {
  return {
    agent_id: principal.agentId,
    runtime_id: principal.runtimeId,
    session_fingerprint: principal.sessionFingerprint,
    ...(principal.relayId !== undefined ? { relay_id: principal.relayId } : {}),
    ...(principal.sessionId !== undefined ? { session_id: principal.sessionId } : {}),
  };
}

function assertOutcome(expect: Json, outcome: Outcome): void {
  if (expect.error) {
    assert.equal(outcome.verified, undefined);
    assert.deepEqual(errorFor(outcome, expect.error), expect.error);
    return;
  }
  assert.equal(outcome.error, undefined, JSON.stringify(outcome.error));
  const verified = outcome.verified!;
  if (expect.allow) {
    assert.equal(verified.kind, "authorization");
    const allow = verified as Authorization;
    const actual: Json = {
      agent_id: allow.agentId,
      principal: wirePrincipal(allow.principal),
      grant_id: allow.grantId,
      scope: allow.scope,
      expires_at: allow.expiresAt,
    };
    if (allow.requestChannel !== undefined) actual.request_channel = allow.requestChannel;
    if (allow.coverage !== undefined) {
      actual.coverage = { covered_by: allow.coverage.coveredBy, standing: allow.coverage.standing, overridden: allow.coverage.overridden };
    }
    assert.deepEqual(actual, expect.allow);
    return;
  }
  const expected = expect.authenticated ?? expect.result;
  assert.equal(verified.agentId, expected.agent_id);
  if (expected.principal) assert.deepEqual(wirePrincipal(verified.principal), expected.principal);
  if (expect.authenticated) assert.equal(verified.kind, "authentication");
}

/** A valid answer for whichever endpoint the request is classified to. */
function allowFor(facts: RequestFacts): Json {
  const principal = { agent_id: "agent-a", runtime_id: "agent-runtime", session_fingerprint: "synthetic-session-fingerprint" };
  if (facts.bodySha256 === undefined && isDiscovery(facts.method, routingPath(facts), facts.body)) {
    return {
      version: "nebartva.request-authentication.v1",
      authenticated: true,
      agent_id: "agent-a",
      expires_at: 1788100030,
      retry: false,
      principal,
    };
  }
  return {
    version: "nebartva.request-authorization.v1",
    allowed: true,
    grant_id: "synthetic-grant",
    scope: "agent",
    expires_at: null,
    retry: false,
    principal,
  };
}

cases("observed-request.json", async ({ input, expect, options }) => {
  const facts = factsFor(input);
  const authority = expect.error ? null : { status: 200, body: allowFor(facts) };
  const outcome = await verifyWith(configFor(), facts, authority, 1788100000, optionsFrom(options));
  if (expect.error) {
    assert.deepEqual(outcome.error, expect.error);
    assert.equal(outcome.sent.length, 0);
    return;
  }
  assert.equal(outcome.error, undefined);
  assert.equal(outcome.sent.length, 1);
  const body = JSON.parse(outcome.sent[0]!.body!);
  assert.equal(body.request_attestation, expect.attestation);
  assert.deepEqual(body.observed_request, expect.observed);
});

cases("discovery.json", ({ input, expect }) => {
  assert.equal(
    isDiscovery(input.method, stripMountPrefix(input.path, input.mount_prefix), bodyBytes(input.body), discoveryFrom(input.options)),
    expect.discovery,
  );
});

cases("authority-request.json", async ({ input, expect }, defaults) => {
  const config = configFor({ ...defaults.config, ...input.config });
  const outcome = await verifyWith(config, factsFor(input.request), input.authority_response, defaults.now, optionsFrom(input.options), input.authorizer ?? {});
  if (expect.usage_error) {
    assert.equal(outcome.usage, true);
    assert.equal(outcome.sent.length, 0);
    return;
  }
  assert.equal(outcome.error, undefined, JSON.stringify(outcome.error));
  assert.equal(outcome.verified!.agentId, expect.result.agent_id);
  const expected = expect.authority_request;
  assert.equal(outcome.sent.length, 1);
  const sent = outcome.sent[0]!;
  assert.equal(sent.method, expected.method);
  assert.equal(sent.url, expected.url);
  for (const [name, value] of Object.entries(expected.headers)) assert.equal(sent.headers[name], value, name);
  assert.deepEqual(JSON.parse(sent.body!), expected.body);
});

for (const [file, endpoint] of [
  ["authorization-decision.json", "/v1/request-authorize"],
  ["authentication-decision.json", "/v1/request-authenticate"],
] as const) {
  cases(file, async ({ input, expect }, defaults) => {
    const outcome = await verifyWith(
      configFor(),
      factsFor(input.request ?? defaults.request),
      input.authority_response,
      defaults.now,
      optionsFrom(input.options),
      {},
      input.call ?? "verify",
    );
    if (expect.usage_error) {
      assert.equal(outcome.usage, true);
      assert.equal(outcome.sent.length, 0);
      return;
    }
    assert.equal(outcome.sent.length, 1);
    assert.ok(outcome.sent[0]!.url.endsWith(endpoint));
    assertOutcome(expect, outcome);
  });
}

cases("principal.json", ({ input, expect }) => {
  try {
    const principal = parsePrincipal(input.principal, input.include_session_id === true);
    assert.deepEqual(wirePrincipal(principal), expect.principal);
  } catch (error) {
    if (!(error instanceof ResourceError)) throw error;
    assert.deepEqual({ error: { category: error.category } }, expect);
  }
});

cases("callback-auth.json", ({ input, expect }, defaults) => {
  const config = configFor(defaults.config);
  try {
    checkCallback(config, input.headers);
    assert.deepEqual({ authorized: true }, expect);
  } catch (error) {
    if (!(error instanceof ResourceError)) throw error;
    assert.deepEqual({ error: { status: error.status, category: error.category } }, expect);
  }
});

/** A body source that records whether the handler read it. */
function trackedBody(text: string): { body: AsyncIterable<Uint8Array>; read: () => boolean } {
  let read = false;
  return {
    read: () => read,
    body: {
      async *[Symbol.asyncIterator]() {
        read = true;
        yield new TextEncoder().encode(text);
      },
    },
  };
}

/** A callback request from a vector: method defaults to POST; body or body_text, padded. */
function callbackRequest(input: Json) {
  const tracked = trackedBody(responseText({ body: input.body, body_text: input.body_text, pad_to_bytes: input.pad_to_bytes }));
  return { tracked, request: { method: input.method ?? "POST", headers: input.headers ?? [], body: tracked.body } };
}

function assertCallbackError(response: CallbackResponse, expected: Json, read: boolean): void {
  assert.equal(response.headers["cache-control"], "no-store");
  assert.deepEqual({ status: response.status, category: JSON.parse(response.body!).error }, expected);
  if (expected.status === 401 || expected.status === 405) assert.equal(read, false, "the body was read before the check");
}

cases("validate.json", async ({ input, expect }, defaults) => {
  const config = configFor(defaults.config);
  const standard = standingAccessPolicy(config.serviceId, defaults.summary);
  const handler = validationHandler(config, (request) => {
    if (input.policy === "fail") throw new Error("live state unavailable");
    return standard(request);
  });
  const { tracked, request } = callbackRequest(input);
  const response = await handler(request);
  if (expect.error) return assertCallbackError(response, expect.error, tracked.read());
  assert.equal(response.status, 200);
  assert.equal(response.headers["content-type"], "application/json");
  assert.deepEqual(JSON.parse(response.body!), expect.response);
});

cases("grant-status.json", async ({ input, expect }, defaults) => {
  const sent: TransportRequest[] = [];
  const authority = input.authority_response;
  const authorizer = new Authorizer(configFor(defaults.config), {
    now: () => defaults.now * 1000,
    transport: async (request) => {
      sent.push(request);
      return { status: authority.status, body: new TextEncoder().encode(responseText(authority)) };
    },
  });
  try {
    const status = await authorizer.grantStatus(input.grant_id);
    assert.deepEqual(
      { grant_id: status.grantId, active: status.active, expires_at: status.expiresAt, revoked_at: status.revokedAt },
      expect.status,
    );
    const expected = expect.authority_request;
    assert.equal(sent.length, 1);
    assert.equal(sent[0]!.method, expected.method);
    assert.equal(sent[0]!.url, expected.url);
    for (const [name, value] of Object.entries(expected.headers)) assert.equal(sent[0]!.headers[name], value, name);
    assert.equal(sent[0]!.body, undefined);
  } catch (error) {
    if (!(error instanceof ResourceError)) throw error;
    assert.deepEqual({ error: { status: error.status, category: error.category } }, expect);
  }
});

function optionFrom(value: Json): GrantOption {
  const option: GrantOption = { scope: value.scope, standing: value.standing };
  if (value.ttl_seconds !== undefined) option.ttlSeconds = value.ttl_seconds;
  return option;
}

function resultFrom(value: Json): ValidationResult {
  if (value.reject) {
    const reject: { code?: Json; maxTtlSeconds?: number } = {};
    if (value.reject.code !== undefined) reject.code = value.reject.code;
    if (value.reject.max_ttl_seconds !== undefined) reject.maxTtlSeconds = value.reject.max_ttl_seconds;
    return { reject };
  }
  const accept = value.accept;
  const result: Json = {
    canonicalType: accept.canonical_type,
    canonicalPayload: accept.canonical_payload,
    display: accept.display,
  };
  if (accept.approval_options) {
    result.approvalOptions = accept.approval_options.map((option: Json): ApprovalOption => ({ ...optionFrom(option), label: option.label }));
  }
  if (accept.additional_data !== undefined) result.additionalData = accept.additional_data;
  return { accept: result };
}

cases("validation-response.json", ({ input, expect }) => {
  try {
    const answer = buildValidationAnswer(optionFrom(input.requested), resultFrom(input.result));
    assert.deepEqual({ response: answer }, expect);
  } catch (error) {
    if (!(error instanceof ResourceError)) throw error;
    assert.deepEqual({ error: { category: error.category } }, expect);
  }
});

function canonicalizerFrom(marker: Json): GrantPolicy["payload"] {
  if (marker === "none") return () => undefined;
  if (marker === "agent") return (_payload, request) => ({ agent: request.agentId });
  if (marker === "fail") {
    return () => {
      throw new Error("synthetic live-state failure");
    };
  }
  return () => new ValidationRejection(marker.reject, marker.max_ttl_seconds);
}

cases("grant-table.json", async ({ input, expect }, defaults) => {
  let policy;
  try {
    if (input.standing_access) {
      const spec = input.standing_access;
      policy = standingAccessPolicy(spec.service_id, spec.summary, spec.title);
    } else policy = grantTablePolicy(
      Object.fromEntries(
        Object.entries(input.table ?? defaults.table).map(([type, entry]: [string, Json]) => {
          const row: GrantPolicy = {
            payload: Object.hasOwn(entry, "canonicalize") ? canonicalizerFrom(entry.canonicalize) : entry.payload,
            title: entry.title,
            summary: entry.summary,
          };
          if (Object.hasOwn(entry, "scopes")) row.scopes = entry.scopes;
          if (Object.hasOwn(entry, "standing")) row.standing = entry.standing;
          if (Object.hasOwn(entry, "max_ttl_seconds")) row.maxTtlSeconds = entry.max_ttl_seconds;
          if (Object.hasOwn(entry, "min_ttl_seconds")) row.minTtlSeconds = entry.min_ttl_seconds;
          if (Object.hasOwn(entry, "canonical_type")) row.canonicalType = entry.canonical_type;
          if (Object.hasOwn(entry, "additional_data")) row.additionalData = entry.additional_data;
          if (Object.hasOwn(entry, "approval_options")) row.approvalOptions = entry.approval_options.map((option: Json) => ({ ...optionFrom(option), label: option.label }));
          return [type, row];
        }),
      ),
    );
  } catch (error) {
    if (!(error instanceof TypeError)) throw error;
    assert.deepEqual(expect, { construction_error: true });
    return;
  }
  assert.equal(expect.construction_error, undefined, "the table was accepted");
  const request = input.request;
  const requested = optionFrom(request.requested);
  let result;
  try {
    result = await policy({ agentId: "agent-a", sessionFingerprint: "f", type: request.type, payload: request.payload, requested });
  } catch {
    assert.deepEqual(expect, { policy_failure: true });
    return;
  }
  assert.deepEqual({ response: buildValidationAnswer(requested, result) }, expect);
});

cases("render.json", async ({ input, expect }, defaults) => {
  const facts = factsFor(input.request ?? defaults.request);
  const outcome = await verifyWith(configFor(), facts, input.authority_response ?? null, defaults.now, optionsFrom(input.options));
  assert.ok(outcome.resourceError, "the request was refused");
  const renderer =
    input.renderer.kind === "json"
      ? renderJsonError
      : jsonRpcErrorRenderer({ ...(input.renderer.code !== undefined ? { code: input.renderer.code } : {}), ...(input.renderer.http_status !== undefined ? { httpStatus: input.renderer.http_status } : {}) });
  const call = facts.bodySha256 === undefined ? parseJsonRpc(facts.body) : undefined;
  const rendered = renderer(outcome.resourceError, { ...(call ? { call } : {}), facts });
  assert.equal(rendered.status, expect.status);
  for (const [name, value] of Object.entries(expect.headers)) assert.equal(rendered.headers[name], value, name);
  assert.deepEqual(JSON.parse(rendered.body), expect.body);
});

cases("revocation.json", async ({ input, expect }, defaults) => {
  const config = configFor(defaults.config);
  const notices: RevocationNotice[] = [];
  const handler = revocationHandler(config, (notice) => {
    if (input.hook === "fail") throw new Error("hook failure");
    notices.push(notice);
  });
  const { tracked, request } = callbackRequest(input);
  const response = await handler(request);
  if (expect.error) {
    assertCallbackError(response, expect.error, tracked.read());
    assert.equal(notices.length, 0);
    return;
  }
  assert.equal(response.status, expect.status);
  assert.equal(notices.length, 1);
  const notice = notices[0]!;
  assert.deepEqual(
    { grant_id: notice.grantId, revoked_at: notice.revokedAt === null ? null : { unix: notice.revokedAt }, reason: notice.reason },
    expect.notice,
  );
});

cases("config.json", ({ input, expect }) => {
  const files: Record<string, string> = input.files ?? {};
  try {
    const read = (path: string): string => {
      if (!Object.hasOwn(files, path)) throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
      return files[path]!;
    };
    const config = loadConfig(input.nebartva, { readTokenFile: read, readCaFile: read });
    assert.deepEqual(
      {
        config: {
          authority_url: config.authorityUrl,
          service_id: config.serviceId,
          service_token: config.serviceToken.reveal(),
          validation_token: config.validationToken.reveal(),
          timeout_ms: config.timeoutMs,
          ...(config.caFile !== undefined ? { ca_file: config.caFile } : {}),
        },
      },
      expect,
    );
    if (config.caFile !== undefined) {
      assert.match(config.caPem!, /BEGIN CERTIFICATE/);
      // The PEM is accepted by the CA transport's TLS options.
      new Authorizer(config);
    }
  } catch (error) {
    if (!(error instanceof ResourceError)) throw error;
    assert.deepEqual({ error: { category: error.category } }, expect);
  }
});

cases("duration.json", ({ input, expect }) => {
  try {
    assert.deepEqual({ milliseconds: parseDuration(input.value) }, expect);
  } catch (error) {
    if (!(error instanceof ResourceError)) throw error;
    assert.deepEqual({ error: { category: error.category } }, expect);
  }
});

cases("body-digest.json", async ({ input, expect }) => {
  const chunks = (input.chunks as Json[]).map((chunk) => bodyBytes(chunk) ?? new Uint8Array(0));
  const full = Buffer.concat(chunks);
  for (const variant of ["iterator", "stream"] as const) {
    const source = (async function* () {
      yield* chunks;
    })();
    const received: Uint8Array[] = [];
    let failure: unknown;
    try {
      if (variant === "iterator") {
        for await (const chunk of verifiedChunks(source, input.body_sha256)) received.push(chunk);
      } else {
        const reader = verifiedStream(source, input.body_sha256).getReader();
        for (;;) {
          const next = await reader.read();
          if (next.done) break;
          received.push(next.value);
        }
      }
    } catch (error) {
      failure = error;
    }
    const body = Buffer.concat(received);
    if (expect.error) {
      assert.ok(failure instanceof ResourceError, `${variant}: expected a ResourceError`);
      assert.deepEqual({ status: failure.status, category: failure.category }, expect.error);
      // The consumer never sees the final bytes of a mismatched body.
      assert.ok(full.length === 0 || body.length < full.length, `${variant}: the final bytes were delivered`);
      continue;
    }
    assert.equal(failure, undefined, `${variant}: ${String(failure)}`);
    assert.deepEqual(new Uint8Array(body), bodyBytes(expect.body) ?? new Uint8Array(0));
  }
});

/** The DER bytes of every CERTIFICATE block in a PEM bundle. */
function pemDers(pem: string): Buffer[] {
  return (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? []).map((block) =>
    Buffer.from(new X509Certificate(block).raw),
  );
}

cases("trust-store.json", async ({ input, expect }, defaults) => {
  if (expect.roots) {
    assert.equal(TRUST_ROOTS_VERSION, expect.roots.version);
    assert.equal(createHash("sha256").update(TRUST_ROOTS_PEM, "utf8").digest("hex"), expect.roots.sha256);
    assert.equal(pemDers(TRUST_ROOTS_PEM).length, expect.roots.certificates);
    return;
  }
  if (input.fingerprint_sha256 !== undefined) {
    const fingerprints = new Set(pemDers(TRUST_ROOTS_PEM).map((der) => createHash("sha256").update(der).digest("hex")));
    assert.equal(fingerprints.has(input.fingerprint_sha256), expect.trusted);
    return;
  }
  const answer = defaults.authority_response;
  const server = createServer({ cert: defaults.server_certificate, key: defaults.server_key }, (_, response) => {
    response.writeHead(answer.status, { "content-type": "application/json" });
    response.end(JSON.stringify(answer.body));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const directory = mkdtempSync(join(tmpdir(), "nebartva-trust-"));
  const caPath = join(directory, "ca.pem");
  writeFileSync(caPath, defaults.test_ca);
  const previous = process.env.SSL_CERT_FILE;
  if (input.connect.ssl_cert_file) process.env.SSL_CERT_FILE = caPath;
  try {
    const block: Json = { ...defaults.config, authority_url: `https://127.0.0.1:${(server.address() as AddressInfo).port}` };
    if (input.connect.ca_file) block.ca_file = caPath;
    const authorizer = new Authorizer(loadConfig(block));
    try {
      const status = await authorizer.grantStatus(defaults.grant_id);
      assert.equal(expect.error, undefined);
      assert.deepEqual(
        { grant_id: status.grantId, active: status.active, expires_at: status.expiresAt, revoked_at: status.revokedAt },
        expect.status,
      );
    } catch (error) {
      if (!(error instanceof ResourceError)) throw error;
      assert.deepEqual({ error: { status: error.status, category: error.category } }, expect);
    }
  } finally {
    if (previous === undefined) delete process.env.SSL_CERT_FILE;
    else process.env.SSL_CERT_FILE = previous;
    server.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

test("every vector file has a runner", () => {
  const kinds = new Set(readdirSync(VECTORS).filter((name) => name.endsWith(".json")).map((name) => load(name).kind));
  const runners = new Set([
    "observed-request", "discovery", "authority-request", "authorization-decision", "authentication-decision", "principal",
    "callback-auth", "validate", "validation-response", "revocation", "config", "duration", "grant-status",
    "body-digest", "grant-table", "render", "trust-store",
  ]);
  assert.deepEqual([...kinds].filter((kind) => !runners.has(kind)), []);
});

after(() => {
  const features = [...skippedFeatures].map(([feature, count]) => `${feature}: ${count}`).join(", ");
  console.log(`resource conformance: ${tally.run} vectors run, ${tally.skipped} skipped (${features || "none"})`);
  assert.equal(tally.skipped, 0, "every shared vector must run");
});
