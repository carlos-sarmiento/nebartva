import type { ResourceConfig } from "./config.ts";
import { DEFAULT_MCP_PATHS, isDiscovery } from "./discovery.ts";
import { ResourceError } from "./errors.ts";
import { isObject, parseStrictJson } from "./json.ts";
import { observe, routingPath } from "./observe.ts";
import type { ObserveOptions } from "./observe.ts";
import { AGENT_ID, isServiceIdentityId, parsePrincipal } from "./principal.ts";
import { readLimited, trustTransport } from "./transport.ts";
import type { Transport } from "./transport.ts";
import type {
  Authentication,
  Authorization,
  Capability,
  Coverage,
  DecisionPolicy,
  GrantStatus,
  JsonValue,
  ObservedRequest,
  Principal,
  RequestFacts,
  Verified,
  VerifyOptions,
} from "./types.ts";

export const AUTHORIZATION_VERSION = "nebartva.request-authorization.v1";
export const AUTHENTICATION_VERSION = "nebartva.request-authentication.v1";
/** Largest accepted authority answer. */
export const MAX_ANSWER_BYTES = 64 * 1024;
/** The authority's 400 refusals of an opt-in the service may not have; also the error categories. A verified
 * service identity that asked for a session ID it cannot have is refused with SERVICE_IDENTITY_HTTP_ONLY, which
 * maps to that category's 403 rather than to a 500. */
export const SESSION_ID_NOT_PERMITTED = "session_id_not_permitted";
export const PRINCIPAL_ON_DENIAL_NOT_PERMITTED = "principal_on_denial_not_permitted";
export const SERVICE_IDENTITY_HTTP_ONLY = "service_identity_http_only";
type Refusal =
  | typeof SESSION_ID_NOT_PERMITTED
  | typeof PRINCIPAL_ON_DENIAL_NOT_PERMITTED
  | typeof SERVICE_IDENTITY_HTTP_ONLY;
/** `<source>:<key>` or `<source>-subagent:<key>`, derived by the authority from the verified session. */
const REQUEST_CHANNEL = /^[a-z][a-z0-9]{0,31}(?:-subagent)?:[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export interface AuthorizerOptions {
  /** Injectable authority transport (tests). Defaults to global `fetch`. */
  transport?: Transport;
  /** Injectable clock in milliseconds (tests). Defaults to `Date.now`. */
  now?: () => number;
  /**
   * The capability authorized when a call names none; default
   * `<service_id>.access` with `{resource: <service_id>}`. Unlike a per-call
   * capability, it does not disable grant-free discovery.
   */
  defaultCapability?: Capability;
}

export type AuthorizeOptions = Omit<VerifyOptions, "discovery" | "discoveryOptions">;

class InvalidAnswer extends Error {}

function invalidAnswer(): never {
  throw new InvalidAnswer("invalid authority answer");
}

/** The absent, null, or empty `reason` an allow or authentication may carry. */
function noReason(answer: Record<string, unknown>): boolean {
  return !Object.hasOwn(answer, "reason") || answer.reason === null || answer.reason === "";
}

function principalOf(answer: Record<string, unknown>, includeSessionId: boolean): Principal {
  try {
    return parsePrincipal(answer.principal, includeSessionId);
  } catch {
    return invalidAnswer();
  }
}

function wireCapability(capability: Capability): Record<string, JsonValue> {
  const wire: Record<string, JsonValue> = { type: capability.type, payload: capability.payload, scope: "session" };
  if (capability.allowTargetSubset) wire.allow_target_subset = true;
  if (capability.allowFieldSubset) wire.allow_field_subset = true;
  return wire;
}

/** An authority reason worth echoing; anything else is dropped. */
const REASON = /^[a-z0-9_]{1,64}$/;
const encoder = new TextEncoder();

function reasonOf(answer: Record<string, unknown>): { reason?: string } {
  return typeof answer.reason === "string" && REASON.test(answer.reason) ? { reason: answer.reason } : {};
}

function strictJsonValue(value: unknown, depth = 0): boolean {
  if (depth > 64) return false;
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every((item) => strictJsonValue(item, depth + 1));
  if (typeof value === "object" && Object.getPrototypeOf(value) === Object.prototype) {
    return Object.values(value).every((item) => strictJsonValue(item, depth + 1));
  }
  return false;
}

/** A capability type is 1 to 128 bytes and its payload strict JSON; anything else is a usage error. */
function checkCapability(capability: Capability): void {
  if (
    typeof capability !== "object" ||
    capability === null ||
    typeof capability.type !== "string" ||
    encoder.encode(capability.type).length < 1 ||
    encoder.encode(capability.type).length > 128 ||
    !strictJsonValue(capability.payload)
  ) {
    throw new TypeError("a capability type is 1 to 128 bytes and its payload strict JSON");
  }
}

/** `maxRemainingTtlSeconds` is an integer of at least 1 when set; anything else is a usage error. */
function checkPolicy(policy: DecisionPolicy | undefined): void {
  if (policy === undefined) return;
  const ttl = policy.maxRemainingTtlSeconds;
  if (ttl !== undefined && (!Number.isSafeInteger(ttl) || ttl < 1)) {
    throw new TypeError("maxRemainingTtlSeconds is an integer of at least 1");
  }
}

function observeWith(facts: RequestFacts, options: Pick<VerifyOptions, "attestation" | "rejectOtherCredentials">) {
  const observeOptions: ObserveOptions = {};
  if (options.attestation !== undefined) observeOptions.attestation = options.attestation;
  if (options.rejectOtherCredentials) observeOptions.rejectOtherCredentials = true;
  return observe(facts, observeOptions);
}

/**
 * Authorizes agent requests online against the Nebartva authority. Holds no
 * per-request state and never retries: each attestation is single-use, and
 * allows are never cached.
 */
export class Authorizer {
  readonly config: ResourceConfig;
  readonly #transport: Transport;
  readonly #now: () => number;
  readonly #defaultCapability: Capability;

  constructor(config: ResourceConfig, options: AuthorizerOptions = {}) {
    this.config = config;
    this.#transport = options.transport ?? trustTransport(config.caPem);
    this.#now = options.now ?? Date.now;
    this.#defaultCapability = options.defaultCapability ?? {
      type: `${config.serviceId}.access`,
      payload: { resource: config.serviceId },
    };
    checkCapability(this.#defaultCapability);
  }

  /** The capability authorized when a call names none. */
  defaultCapability(): Capability {
    return this.#defaultCapability;
  }

  /**
   * Observe, classify, call the authority, validate its answer strictly, and
   * apply the decision policy. Returns the verified principal or throws
   * `ResourceError`.
   */
  async verify(facts: RequestFacts, options: VerifyOptions = {}): Promise<Verified> {
    const { attestation, observed } = observeWith(facts, options);
    const onMcp = onMcpPath(facts, options.discoveryOptions?.paths);
    const mode = options.discovery ?? "auto";
    let authenticate = mode === "authenticate";
    if (mode === "auto" && options.capability === undefined && facts.bodySha256 === undefined) {
      authenticate = isDiscovery(facts.method, routingPath(facts), facts.body, options.discoveryOptions);
    }
    if (authenticate) return this.#authenticate(attestation, observed, options.includeSessionId === true, onMcp);
    return this.#authorize(attestation, observed, options, onMcp);
  }

  /** Authorize a capability; never takes the discovery path. */
  async authorize(facts: RequestFacts, options: AuthorizeOptions = {}): Promise<Authorization> {
    const { attestation, observed } = observeWith(facts, options);
    return this.#authorize(attestation, observed, options, onMcpPath(facts));
  }

  /**
   * Authenticate identity only (`/v1/request-authenticate`); no grant is
   * checked. `includeSessionId` asks for the raw session ID in the principal.
   */
  async authenticate(
    facts: RequestFacts,
    options: Pick<VerifyOptions, "includeSessionId" | "attestation" | "rejectOtherCredentials"> = {},
  ): Promise<Authentication> {
    const { attestation, observed } = observeWith(facts, options);
    return this.#authenticate(attestation, observed, options.includeSessionId === true, onMcpPath(facts));
  }

  /**
   * Read a grant the service owns (`GET /v1/grants/{grant_id}`). A grant the
   * authority does not know is `grant_not_found` (404).
   */
  async grantStatus(grantId: string): Promise<GrantStatus> {
    if (typeof grantId !== "string" || grantId === "") throw new TypeError("grantId must be a non-empty string");
    const answer = await this.#call("GET", `/v1/grants/${encodeURIComponent(grantId)}`, undefined, true);
    if (answer === null) throw new ResourceError("grant_not_found", "grant not found");
    try {
      const integerOrNull = (value: unknown): value is number | null => value === null || Number.isSafeInteger(value);
      if (
        answer.grant_id !== grantId ||
        typeof answer.active !== "boolean" ||
        !Object.hasOwn(answer, "expires_at") ||
        !integerOrNull(answer.expires_at) ||
        !Object.hasOwn(answer, "revoked_at") ||
        !integerOrNull(answer.revoked_at)
      ) {
        invalidAnswer();
      }
      return {
        grantId,
        active: answer.active as boolean,
        expiresAt: answer.expires_at as number | null,
        revokedAt: answer.revoked_at as number | null,
      };
    } catch {
      throw new ResourceError("authority_unavailable", "Nebartva authority unavailable or invalid response");
    }
  }

  #seconds(): number {
    const now = this.#now() / 1000;
    if (!Number.isFinite(now)) invalidAnswer();
    return now;
  }

  async #authorize(
    attestation: string,
    observed: ObservedRequest,
    options: AuthorizeOptions,
    onMcp: boolean,
  ): Promise<Authorization> {
    const capability = options.capability ?? this.defaultCapability();
    checkCapability(capability);
    checkPolicy(options.policy);
    const key = observed.idempotency_key;
    const request: Record<string, unknown> = {
      version: AUTHORIZATION_VERSION,
      request_attestation: attestation,
      observed_request: observed,
      capability: wireCapability(capability),
      operation: key !== undefined ? { operation_id: key } : {},
      include_principal: true,
    };
    if (options.includeRequestChannel) request.include_request_channel = true;
    if (options.responseDetail === "coverage") request.response_detail = "coverage";
    const includeSessionId = options.includeSessionId === true;
    const onDenial = options.includePrincipalOnDenial === true;
    const refusals = new Set<Refusal>();
    if (includeSessionId) {
      request.include_session_id = true;
      refusals.add(SESSION_ID_NOT_PERMITTED);
      refusals.add(SERVICE_IDENTITY_HTTP_ONLY);
    }
    if (onDenial) {
      request.include_principal_on_denial = true;
      refusals.add(PRINCIPAL_ON_DENIAL_NOT_PERMITTED);
    }
    const answer = (await this.#call("POST", "/v1/request-authorize", request, false, AUTHORIZATION_VERSION, refusals))!;
    const detail = { capability, service: this.config.serviceId };
    let result: Authorization;
    try {
      if (
        answer.version !== AUTHORIZATION_VERSION ||
        typeof answer.allowed !== "boolean" ||
        typeof answer.retry !== "boolean" ||
        !Object.hasOwn(answer, "expires_at") ||
        !(answer.expires_at === null || Number.isSafeInteger(answer.expires_at))
      ) {
        invalidAnswer();
      }
      if (!answer.allowed) {
        let principal: Principal | undefined;
        if (Object.hasOwn(answer, "principal")) {
          if (!onDenial) invalidAnswer();
          principal = principalOf(answer, includeSessionId);
        }
        throw new ResourceError("grant_required", "Nebartva grant required", {
          ...detail,
          ...reasonOf(answer),
          ...(principal !== undefined ? { principal } : {}),
        });
      }
      const expiresAt = answer.expires_at as number | null;
      if (
        typeof answer.grant_id !== "string" ||
        answer.grant_id === "" ||
        (answer.scope !== "session" && answer.scope !== "agent") ||
        !noReason(answer) ||
        (expiresAt !== null && expiresAt <= this.#seconds())
      ) {
        invalidAnswer();
      }
      const principal = principalOf(answer, includeSessionId);
      result = {
        kind: "authorization",
        agentId: principal.agentId,
        principal,
        grantId: answer.grant_id,
        scope: answer.scope,
        expiresAt,
        capability,
      };
      // An explicit null is the same as an absent member, as the authority's strict decoder reads it.
      if (options.includeRequestChannel && answer.request_channel !== undefined && answer.request_channel !== null) {
        if (typeof answer.request_channel !== "string" || !REQUEST_CHANNEL.test(answer.request_channel)) invalidAnswer();
        result.requestChannel = answer.request_channel;
      }
      if (options.responseDetail === "coverage") {
        // All three members or none; a null member counts as absent.
        const present = ["covered_by", "standing", "overridden"].map((name) => answer[name] !== undefined && answer[name] !== null);
        if (present.some(Boolean)) {
          if (
            !present.every(Boolean) ||
            (answer.covered_by !== "session" && answer.covered_by !== "agent") ||
            typeof answer.standing !== "boolean" ||
            typeof answer.overridden !== "boolean"
          ) {
            invalidAnswer();
          }
          const coverage: Coverage = { coveredBy: answer.covered_by, standing: answer.standing, overridden: answer.overridden };
          result.coverage = coverage;
        }
      }
      // An exact replay of an attestation already used: the authority repeats
      // its recorded allow. Refuse it; the caller needs a fresh attestation.
      if (answer.retry) throw new ResourceError("replay_detected", "Nebartva request attestation already used");
    } catch (error) {
      if (error instanceof ResourceError) throw error;
      throw new ResourceError("authority_unavailable", "Nebartva authority unavailable or invalid response");
    }
    // Refused before any decision policy: no policy makes MCP right.
    if (onMcp && isServiceIdentityId(result.principal.agentId)) throw serviceIdentityHttpOnly();
    this.#applyPolicy(result, options.policy, detail);
    return result;
  }

  #applyPolicy(
    result: Authorization,
    policy: DecisionPolicy | undefined,
    detail: { capability: Capability; service: string },
  ): void {
    if (!policy) return;
    const refuse = (reason: string): never => {
      throw new ResourceError("grant_required", "Nebartva grant refused by the route's decision policy", {
        ...detail,
        reason,
      });
    };
    if (policy.requireSessionScope && result.scope !== "session") refuse("session_scope_required");
    if (policy.refuseStanding && result.expiresAt === null) refuse("standing_refused");
    if (policy.maxRemainingTtlSeconds !== undefined) {
      let seconds: number;
      try {
        seconds = this.#seconds();
      } catch {
        throw new ResourceError("authority_unavailable", "clock unavailable");
      }
      if (result.expiresAt === null || result.expiresAt - seconds > policy.maxRemainingTtlSeconds) {
        refuse("remaining_ttl_exceeded");
      }
    }
  }

  async #authenticate(
    attestation: string,
    observed: ObservedRequest,
    includeSessionId: boolean,
    onMcp: boolean,
  ): Promise<Authentication> {
    const request: Record<string, unknown> = {
      version: AUTHENTICATION_VERSION,
      request_attestation: attestation,
      observed_request: observed,
      include_principal: true,
    };
    if (includeSessionId) request.include_session_id = true;
    const refusals = new Set<Refusal>(
      includeSessionId ? [SESSION_ID_NOT_PERMITTED, SERVICE_IDENTITY_HTTP_ONLY] : [],
    );
    const answer = (await this.#call("POST", "/v1/request-authenticate", request, false, AUTHENTICATION_VERSION, refusals))!;
    try {
      if (
        answer.version !== AUTHENTICATION_VERSION ||
        typeof answer.authenticated !== "boolean" ||
        typeof answer.retry !== "boolean"
      ) {
        invalidAnswer();
      }
      if (!answer.authenticated) {
        // The authority's answer to an attestation already used.
        if (answer.reason === "replay_detected")
          throw new ResourceError("replay_detected", "Nebartva request attestation already used");
        throw new ResourceError("identity_invalid", "invalid Nebartva request identity", reasonOf(answer));
      }
      if (
        typeof answer.agent_id !== "string" ||
        !AGENT_ID.test(answer.agent_id) ||
        !Number.isSafeInteger(answer.expires_at) ||
        (answer.expires_at as number) <= this.#seconds() ||
        !noReason(answer)
      ) {
        invalidAnswer();
      }
      const principal = principalOf(answer, includeSessionId);
      if (principal.agentId !== answer.agent_id) invalidAnswer();
      if (answer.retry) throw new ResourceError("replay_detected", "Nebartva request attestation already used");
      if (onMcp && isServiceIdentityId(principal.agentId)) throw serviceIdentityHttpOnly();
      return { kind: "authentication", agentId: principal.agentId, principal, expiresAt: answer.expires_at as number };
    } catch (error) {
      if (error instanceof ResourceError) throw error;
      throw new ResourceError("authority_unavailable", "Nebartva authority unavailable or invalid response");
    }
  }

  /**
   * One authority call with a total deadline; any failure is
   * `authority_unavailable`. A 400 answer of `refusalVersion` that refuses a
   * requested opt-in (a reason in `refusals`) is that reason's category.
   */
  async #call(
    method: "GET" | "POST",
    path: string,
    body: unknown,
    notFoundIsNull = false,
    refusalVersion?: string,
    refusals: ReadonlySet<Refusal> = new Set(),
  ): Promise<Record<string, unknown> | null> {
    let refused: Refusal | undefined;
    // A referenced timer (cleared when the call settles) so the deadline holds
    // even when nothing else keeps the event loop alive.
    const controller = new AbortController();
    const signal = controller.signal;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort(new Error("authority deadline"));
        reject(new Error("authority deadline"));
      }, this.config.timeoutMs);
    });
    deadline.catch(() => {});
    try {
      const headers: Record<string, string> = {
        authorization: `Bearer ${this.config.serviceToken.reveal()}`,
        accept: "application/json",
      };
      const request: Parameters<Transport>[0] = { method, url: this.config.endpoint(path), headers, signal };
      if (body !== undefined) {
        headers["content-type"] = "application/json";
        request.body = JSON.stringify(body);
      }
      const response = await Promise.race([this.#transport(request), deadline]);
      if (notFoundIsNull && response.status === 404) {
        await Promise.race([readLimited(response.body, MAX_ANSWER_BYTES, signal).catch(() => {}), deadline]);
        return null;
      }
      const refusal = refusals.size > 0 && response.status === 400;
      if (response.status !== 200 && !refusal) {
        const stream = response.body as { cancel?: () => Promise<void> } | null;
        if (stream && typeof stream.cancel === "function") stream.cancel().catch(() => {});
        throw new Error("unexpected authority status");
      }
      const bytes = await Promise.race([readLimited(response.body, MAX_ANSWER_BYTES, signal), deadline]);
      const answer = parseStrictJson(bytes);
      if (!isObject(answer)) throw new Error("authority answer is not an object");
      if (refusal) {
        const decision = Object.hasOwn(answer, "allowed") ? answer.allowed : answer.authenticated;
        if (
          answer.version === refusalVersion &&
          refusals.has(answer.reason as Refusal) &&
          decision === false &&
          !Object.hasOwn(answer, "principal")
        ) {
          refused = answer.reason as Refusal;
        }
        throw new Error("authority refused the request");
      }
      return answer;
    } catch {
      if (refused !== undefined) {
        // The authority verified a service identity that asked for a session ID
        // it cannot have: the same answer the package gives locally for a
        // service identity on an MCP path.
        if (refused === SERVICE_IDENTITY_HTTP_ONLY) throw serviceIdentityHttpOnly();
        throw new ResourceError(refused, "this service's registration does not permit the requested opt-in");
      }
      throw new ResourceError("authority_unavailable", "Nebartva authority unavailable or invalid response");
    } finally {
      clearTimeout(timer);
    }
  }
}

/** Whether the request's routing path is one of the MCP paths (the discovery paths). */
function onMcpPath(facts: RequestFacts, paths: readonly string[] = DEFAULT_MCP_PATHS): boolean {
  return paths.includes(routingPath(facts));
}

/** A service identity on an MCP path: MCP is for agents. */
function serviceIdentityHttpOnly(): ResourceError {
  return new ResourceError("service_identity_http_only", "a service identity calls the service's HTTP API, not MCP");
}
