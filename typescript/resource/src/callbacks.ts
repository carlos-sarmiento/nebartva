import { createHash, timingSafeEqual } from "node:crypto";
import { readBody } from "./body.ts";
import type { BodySource } from "./body.ts";
import type { ResourceConfig } from "./config.ts";
import { ResourceError } from "./errors.ts";
import { isObject, jsonEqual, parseStrictJson } from "./json.ts";
import { headerValues } from "./observe.ts";
import { AGENT_ID } from "./principal.ts";
import type { HeaderInput, JsonValue, Scope } from "./types.ts";

/** The standard callback paths on the service's public origin. */
export const VALIDATE_PATH = "/.well-known/nebartva/validate";
export const REVOCATIONS_PATH = "/.well-known/nebartva/revocations";
export const MAX_VALIDATION_BODY = 64 * 1024;
export const MAX_REVOCATION_BODY = 16 * 1024;
/** Longest finite grant (one year). */
export const MAX_TTL_SECONDS = 31_536_000;
/** The authority's production `maximum_approval_options`. */
export const MAX_APPROVAL_OPTIONS = 8;

// ---------------------------------------------------------------- credential

function digest(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

/**
 * Require `Authorization: Bearer <validation_token>`, compared in constant
 * time over SHA-256 digests. Missing, repeated, padded, or wrong values
 * (including the service token) throw `callback_unauthorized` (401).
 */
export function checkCallback(config: ResourceConfig, headers: HeaderInput): void {
  const values = headerValues(headers, "authorization");
  const supplied = values.length === 1 ? values[0]! : "";
  const expected = `Bearer ${config.validationToken.reveal()}`;
  const match = timingSafeEqual(digest(supplied), digest(expected));
  if (!match || values.length !== 1) {
    throw new ResourceError("callback_unauthorized", "invalid callback credential");
  }
}

// ------------------------------------------------------------ framework-neutral I/O

/** A received callback request. The body is read only after the credential check. */
export interface CallbackRequest {
  method: string;
  headers: HeaderInput;
  body: BodySource;
}

/** A callback answer for an adapter to send. */
export interface CallbackResponse {
  status: number;
  headers: Record<string, string>;
  body?: string;
}

export type CallbackHandler = (request: CallbackRequest) => Promise<CallbackResponse>;

const JSON_HEADERS = { "content-type": "application/json", "cache-control": "no-store" } as const;

function json(status: number, value: unknown): CallbackResponse {
  return { status, headers: { ...JSON_HEADERS }, body: JSON.stringify(value) };
}

function failure(error: ResourceError, extra: Record<string, string> = {}): CallbackResponse {
  const response = json(error.status ?? 500, { error: error.category });
  Object.assign(response.headers, extra);
  return response;
}

// ------------------------------------------------------------ validation types

/** A grant option. Standing options are agent-scoped without a TTL; finite ones carry `ttlSeconds`. */
export interface GrantOption {
  scope: Scope;
  standing: boolean;
  ttlSeconds?: number;
}

/** An approval alternative offered to the approver. */
export interface ApprovalOption extends GrantOption {
  label: string;
}

/** The authority's validation request, strictly decoded. */
export interface ValidationRequest {
  agentId: string;
  sessionFingerprint: string;
  type: string;
  payload: JsonValue;
  requested: GrantOption;
}

export type RejectionCode =
  | "request_invalid"
  | "scope_unsupported"
  | "standing_unsupported"
  | "capability_invalid"
  | "ttl_out_of_range";

const REJECTION_CODES: ReadonlySet<string> = new Set([
  "request_invalid",
  "scope_unsupported",
  "standing_unsupported",
  "capability_invalid",
  "ttl_out_of_range",
]);

export interface ValidationAccept {
  canonicalType: string;
  canonicalPayload: JsonValue;
  display: { title: string; summary: string };
  approvalOptions?: readonly ApprovalOption[];
  additionalData?: JsonValue;
}

export interface ValidationReject {
  /** Absent for a bare `{"valid": false}`. */
  code?: RejectionCode;
  /** Required with, and only with, `ttl_out_of_range`. */
  maxTtlSeconds?: number;
}

/** A policy's answer. */
export type ValidationResult = { accept: ValidationAccept } | { reject: ValidationReject };

/** A validation policy; it may consult live state. */
export type ValidationPolicy = (request: ValidationRequest) => ValidationResult | Promise<ValidationResult>;

export function accept(value: ValidationAccept): ValidationResult {
  return { accept: value };
}

export function reject(code?: RejectionCode, maxTtlSeconds?: number): ValidationResult {
  const value: ValidationReject = {};
  if (code !== undefined) value.code = code;
  if (maxTtlSeconds !== undefined) value.maxTtlSeconds = maxTtlSeconds;
  return { reject: value };
}

// ------------------------------------------------------------ decoding

function validOption(value: unknown, labelled: boolean): value is Record<string, unknown> {
  if (!isObject(value)) return false;
  const allowed = labelled ? ["label", "scope", "standing", "ttl_seconds"] : ["scope", "standing", "ttl_seconds"];
  if (!Object.keys(value).every((key) => allowed.includes(key))) return false;
  if ((value.scope !== "session" && value.scope !== "agent") || typeof value.standing !== "boolean") return false;
  const hasTtl = Object.hasOwn(value, "ttl_seconds");
  if (value.standing) return !hasTtl && value.scope === "agent";
  return hasTtl && Number.isSafeInteger(value.ttl_seconds) && (value.ttl_seconds as number) >= 1 && (value.ttl_seconds as number) <= MAX_TTL_SECONDS;
}

function optionFromWire(value: Record<string, unknown>): GrantOption {
  const option: GrantOption = { scope: value.scope as Scope, standing: value.standing as boolean };
  if (Object.hasOwn(value, "ttl_seconds")) option.ttlSeconds = value.ttl_seconds as number;
  return option;
}

function optionToWire(option: GrantOption | ApprovalOption): Record<string, JsonValue> {
  const wire: Record<string, JsonValue> = {};
  if ("label" in option) wire.label = option.label;
  wire.scope = option.scope;
  wire.standing = option.standing;
  if (option.ttlSeconds !== undefined) wire.ttl_seconds = option.ttlSeconds;
  return wire;
}

/** The key the authority deduplicates options by: scope, standing, and TTL (not the label). */
export function optionKey(option: GrantOption): string {
  return `${option.scope}|${option.standing}|${option.ttlSeconds ?? ""}`;
}

/**
 * Strictly decode a validation request: exactly `agent_id`,
 * `session_fingerprint`, `type`, `payload`, and `requested`, with a valid
 * requested option. Returns undefined when the request is malformed.
 */
export function decodeValidationRequest(value: unknown): ValidationRequest | undefined {
  const keys = ["agent_id", "session_fingerprint", "type", "payload", "requested"];
  if (
    !isObject(value) ||
    Object.keys(value).length !== keys.length ||
    !keys.every((key) => Object.hasOwn(value, key)) ||
    typeof value.agent_id !== "string" ||
    !AGENT_ID.test(value.agent_id) ||
    typeof value.session_fingerprint !== "string" ||
    value.session_fingerprint === "" ||
    typeof value.type !== "string" ||
    value.type === "" ||
    !validOption(value.requested, false)
  ) {
    return undefined;
  }
  return {
    agentId: value.agent_id,
    sessionFingerprint: value.session_fingerprint,
    type: value.type,
    payload: value.payload as JsonValue,
    requested: optionFromWire(value.requested as Record<string, unknown>),
  };
}

// ------------------------------------------------------------ answer builder

function bytes(value: string): number {
  return Buffer.byteLength(value, "utf8");
}

function isJsonValue(value: unknown, depth = 0): value is JsonValue {
  if (depth > 512) return false;
  if (value === null || typeof value === "boolean" || typeof value === "string") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every((item) => isJsonValue(item, depth + 1));
  if (isObject(value) && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return Object.values(value).every((item) => isJsonValue(item, depth + 1));
  }
  return false;
}

function refuse(message: string): never {
  throw new ResourceError("validation_response_invalid", message);
}

/**
 * Turn a policy result into the wire answer, refusing anything the authority
 * would reject (`validation_response_invalid`, a service programming error).
 * `requested_option` always echoes the request's own option.
 */
export function buildValidationAnswer(requested: GrantOption, result: ValidationResult): Record<string, JsonValue> {
  if (!isObject(result)) refuse("a policy result is { accept } or { reject }");
  if ("reject" in result) {
    const { code, maxTtlSeconds } = result.reject ?? {};
    if (code === undefined) {
      if (maxTtlSeconds !== undefined) refuse("max_ttl_seconds needs ttl_out_of_range");
      return { valid: false };
    }
    if (!REJECTION_CODES.has(code)) refuse("unknown rejection code");
    if (code === "ttl_out_of_range") {
      if (!Number.isSafeInteger(maxTtlSeconds) || maxTtlSeconds! < 1 || maxTtlSeconds! > MAX_TTL_SECONDS) {
        refuse("ttl_out_of_range needs max_ttl_seconds from 1 to 31536000");
      }
      return { valid: false, rejection_code: code, max_ttl_seconds: maxTtlSeconds! };
    }
    if (maxTtlSeconds !== undefined) refuse("only ttl_out_of_range carries max_ttl_seconds");
    return { valid: false, rejection_code: code };
  }
  if (!("accept" in result) || !isObject(result.accept)) refuse("a policy result is { accept } or { reject }");
  const value = result.accept;
  const requestedWire = optionToWire(requested);
  if (!validOption(requestedWire, false)) refuse("the requested option is invalid");
  if (typeof value.canonicalType !== "string" || bytes(value.canonicalType) < 1 || bytes(value.canonicalType) > 128) {
    refuse("canonical_type must be 1 to 128 bytes");
  }
  if (value.canonicalPayload === undefined || !isJsonValue(value.canonicalPayload)) refuse("canonical_payload must be JSON");
  const display = value.display;
  if (!isObject(display) || typeof display.title !== "string" || typeof display.summary !== "string") {
    refuse("display needs a title and a summary");
  }
  if (bytes(display.title) < 1 || bytes(display.title) > 160) refuse("display.title must be 1 to 160 bytes");
  if (bytes(display.summary) < 1 || bytes(display.summary) > 1000) refuse("display.summary must be 1 to 1000 bytes");
  const options = value.approvalOptions ?? [];
  if (!Array.isArray(options) || options.length > MAX_APPROVAL_OPTIONS) refuse("at most 8 approval options");
  const seen = new Set([optionKey(requested)]);
  const approval: JsonValue[] = [];
  for (const candidate of options as readonly unknown[]) {
    if (!isObject(candidate)) refuse("an approval option is invalid");
    const option = candidate as unknown as ApprovalOption;
    const wire = optionToWire(option);
    if (!validOption(wire, true) || typeof option.label !== "string" || bytes(option.label) < 1 || bytes(option.label) > 80) {
      refuse("an approval option is invalid");
    }
    const key = optionKey(option);
    if (seen.has(key)) refuse("an approval option repeats the requested option or another option");
    seen.add(key);
    approval.push(wire);
  }
  const answer: Record<string, JsonValue> = {
    valid: true,
    canonical_type: value.canonicalType,
    canonical_payload: value.canonicalPayload,
  };
  if (value.additionalData !== undefined && value.additionalData !== null) {
    if (!isJsonValue(value.additionalData)) refuse("additional_data must be JSON");
    answer.additional_data = value.additionalData;
  }
  answer.requested_option = requestedWire;
  answer.approval_options = approval;
  answer.display = { title: display.title, summary: display.summary };
  return answer;
}

// ------------------------------------------------------------ handlers

/**
 * The validation callback. Order: `POST` (else 405), callback credential
 * (401), body at most 64 KiB (413), strict decode (a malformed request
 * answers `request_invalid`), policy, then the answer builder (500 when the policy produced
 * an answer the authority would reject). A policy that throws answers 503 so
 * the authority reports the service unavailable.
 */
export function validationHandler(config: ResourceConfig, policy: ValidationPolicy): CallbackHandler {
  return async (request) => {
    try {
      if (request.method !== "POST") throw new ResourceError("method_not_allowed");
      checkCallback(config, request.headers);
      const body = await readBody(request.body, MAX_VALIDATION_BODY);
      let decoded: ValidationRequest | undefined;
      try {
        decoded = decodeValidationRequest(parseStrictJson(body));
      } catch {
        decoded = undefined;
      }
      if (!decoded) return json(200, { valid: false, rejection_code: "request_invalid" });
      let result: ValidationResult;
      try {
        result = await policy(decoded);
      } catch (error) {
        if (error instanceof ResourceError) throw error;
        throw new ResourceError("validation_unavailable", "validation policy failed");
      }
      return json(200, buildValidationAnswer(decoded.requested, result));
    } catch (error) {
      if (!(error instanceof ResourceError)) return failure(new ResourceError("validation_unavailable"));
      return failure(error, error.category === "method_not_allowed" ? { allow: "POST" } : {});
    }
  };
}

/**
 * Today's canonical standing-access validator: the request must be
 * `<service_id>.access` with payload `{resource: <service_id>}` (else
 * `capability_invalid`), at `agent` scope (else `scope_unsupported`), and
 * standing without a TTL (else `request_invalid`). The answer has no approval
 * options and the title `<service_id> access`.
 */
export function standingAccessPolicy(serviceId: string, summary: string, title?: string): ValidationPolicy {
  if (typeof serviceId !== "string" || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(serviceId)) {
    throw new TypeError("serviceId must match [a-z0-9][a-z0-9_-]{0,63}");
  }
  if (typeof summary !== "string" || summary === "") throw new TypeError("the standing-access summary is required");
  // An empty title selects the default.
  title = title || `${serviceId} access`;
  const type = `${serviceId}.access`;
  const payload = { resource: serviceId };
  return (request) => {
    if (request.type !== type || !jsonEqual(request.payload, payload)) return reject("capability_invalid");
    if (request.requested.scope !== "agent") return reject("scope_unsupported");
    if (!request.requested.standing) return reject("request_invalid");
    return accept({ canonicalType: type, canonicalPayload: payload, display: { title, summary }, approvalOptions: [] });
  };
}

/** Thrown or returned by a grant-table payload canonicalizer to reject with a code. */
export class ValidationRejection {
  readonly code: RejectionCode | undefined;
  readonly maxTtlSeconds: number | undefined;
  constructor(code?: RejectionCode, maxTtlSeconds?: number) {
    this.code = code;
    this.maxTtlSeconds = maxTtlSeconds;
  }
}

type Derived<T> = T | ((canonicalPayload: JsonValue, request: ValidationRequest) => T);

/** One grant type in a `grantTablePolicy`. Invalid rules throw `TypeError` when the table is built. */
export interface GrantPolicy {
  /**
   * The canonical payload: an exact JSON value the request must equal, or a
   * canonicalizer of the payload and the request returning the canonical
   * payload, `undefined` or `null` (`capability_invalid`), or a
   * `ValidationRejection`. It may be async; any other failure is a policy
   * failure (503 `validation_unavailable`).
   */
  payload:
    | JsonValue
    | ((payload: JsonValue, request: ValidationRequest) => JsonValue | ValidationRejection | undefined | Promise<JsonValue | ValidationRejection | undefined>);
  /** Defaults to the table key. */
  canonicalType?: string;
  title: Derived<string>;
  summary: Derived<string>;
  /** Grant scopes accepted; default both. Others answer `scope_unsupported`. */
  scopes?: readonly Scope[];
  /** Whether standing access is accepted; default false (`standing_unsupported`). */
  standing?: boolean;
  /**
   * Longest finite TTL, 1 to 31536000. Without it the row offers no finite
   * grant and a finite request is `request_invalid`; a longer request is
   * `ttl_out_of_range`.
   */
  maxTtlSeconds?: number;
  /**
   * Shortest finite TTL, 1 to `maxTtlSeconds`. Shorter requests answer
   * `ttl_out_of_range` with `maxTtlSeconds`, the authority's only TTL code.
   */
  minTtlSeconds?: number;
  /**
   * At most 8 distinct alternatives offered to the approver, each satisfying
   * the row's rules; the one equal to the requested option is not offered.
   */
  approvalOptions?: readonly ApprovalOption[];
  additionalData?: Derived<JsonValue | undefined>;
}

function derive<T>(value: Derived<T>, payload: JsonValue, request: ValidationRequest): T {
  return typeof value === "function" ? (value as (p: JsonValue, r: ValidationRequest) => T)(payload, request) : value;
}

function permits(entry: GrantPolicy, option: GrantOption): boolean {
  if (!(entry.scopes ?? ["session", "agent"]).includes(option.scope)) return false;
  if (option.standing) return entry.standing === true;
  return (
    entry.maxTtlSeconds !== undefined &&
    option.ttlSeconds !== undefined &&
    option.ttlSeconds >= (entry.minTtlSeconds ?? 1) &&
    option.ttlSeconds <= entry.maxTtlSeconds
  );
}

function checkGrantPolicy(type: string, entry: GrantPolicy): void {
  const fail = (message: string): never => {
    throw new TypeError(`grant policy ${type}: ${message}`);
  };
  const scopes = entry.scopes ?? ["session", "agent"];
  if (scopes.length === 0 || !scopes.every((scope) => scope === "session" || scope === "agent")) fail("scopes is a non-empty list of session and agent");
  if (entry.standing !== undefined && typeof entry.standing !== "boolean") fail("standing is a boolean");
  const maximum = entry.maxTtlSeconds;
  if (maximum !== undefined && (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > MAX_TTL_SECONDS)) fail("maxTtlSeconds is 1 to 31536000");
  const minimum = entry.minTtlSeconds;
  if (minimum !== undefined && (maximum === undefined || !Number.isSafeInteger(minimum) || minimum < 1 || minimum > maximum)) fail("minTtlSeconds is 1 to maxTtlSeconds");
  if (entry.standing !== true && maximum === undefined) fail("the row accepts no grant: allow standing or set maxTtlSeconds");
  if (entry.canonicalType !== undefined && (typeof entry.canonicalType !== "string" || bytes(entry.canonicalType) < 1 || bytes(entry.canonicalType) > 128)) fail("canonicalType is 1 to 128 bytes");
  for (const name of ["title", "summary"] as const) {
    const value = entry[name];
    if (!(typeof value === "function" || (typeof value === "string" && value !== ""))) fail(`${name} is a non-empty string or a function`);
  }
  const options = entry.approvalOptions ?? [];
  if (options.length > MAX_APPROVAL_OPTIONS) fail("at most 8 approval options");
  const seen = new Set<string>();
  for (const option of options) {
    if (
      !validOption(optionToWire(option), true) ||
      typeof option.label !== "string" ||
      bytes(option.label) < 1 ||
      bytes(option.label) > 80 ||
      !permits(entry, option)
    ) {
      fail("every approval option is valid and satisfies the row's rules");
    }
    if (seen.has(optionKey(option))) fail("approval options are distinct");
    seen.add(optionKey(option));
  }
}

/**
 * The per-type grant table services hand-roll today. Checks run in order:
 * type and payload (`capability_invalid`), scope (`scope_unsupported`),
 * standing (`standing_unsupported`), then finite rules (`request_invalid`
 * without a maximum, else `ttl_out_of_range`). Throws `TypeError` for an
 * invalid table.
 */
export function grantTablePolicy(table: Readonly<Record<string, GrantPolicy>>): ValidationPolicy {
  const entries = Object.entries(table);
  if (entries.length === 0) throw new TypeError("a grant table needs at least one entry");
  for (const [type, entry] of entries) checkGrantPolicy(type, entry);
  return async (request) => {
    if (!Object.hasOwn(table, request.type)) return reject("capability_invalid");
    const entry = table[request.type]!;
    let canonical: JsonValue | ValidationRejection | undefined;
    try {
      canonical =
        typeof entry.payload === "function"
          ? await entry.payload(request.payload, request)
          : jsonEqual(request.payload, entry.payload)
            ? entry.payload
            : undefined;
    } catch (error) {
      if (error instanceof ValidationRejection) canonical = error;
      else throw error;
    }
    if (canonical === undefined || canonical === null) return reject("capability_invalid");
    if (canonical instanceof ValidationRejection) return reject(canonical.code, canonical.maxTtlSeconds);
    const requested = request.requested;
    if (!(entry.scopes ?? ["session", "agent"]).includes(requested.scope)) return reject("scope_unsupported");
    if (requested.standing) {
      if (!entry.standing) return reject("standing_unsupported");
    } else {
      if (entry.maxTtlSeconds === undefined) return reject("request_invalid");
      const ttl = requested.ttlSeconds ?? 0;
      if (ttl > entry.maxTtlSeconds || ttl < (entry.minTtlSeconds ?? 1)) {
        return reject("ttl_out_of_range", entry.maxTtlSeconds);
      }
    }
    const key = optionKey(requested);
    const result: ValidationAccept = {
      canonicalType: entry.canonicalType ?? request.type,
      canonicalPayload: canonical,
      display: { title: derive(entry.title, canonical, request), summary: derive(entry.summary, canonical, request) },
      approvalOptions: (entry.approvalOptions ?? []).filter((option) => optionKey(option) !== key),
    };
    const additional = entry.additionalData === undefined ? undefined : derive(entry.additionalData, canonical, request);
    if (additional !== undefined) result.additionalData = additional;
    return accept(result);
  };
}

// ------------------------------------------------------------ revocation

/** A revocation push. */
export interface RevocationNotice {
  grantId: string;
  /** Unix seconds, or null when absent. */
  revokedAt: number | null;
  reason: string | null;
}

const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?(?:([Zz])|([+-])(\d{2}):(\d{2}))$/;

function rfc3339Seconds(text: string): number | undefined {
  const match = RFC3339.exec(text);
  if (!match) return undefined;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const offsetHours = match[10] === undefined ? 0 : Number(match[10]);
  const offsetMinutes = match[11] === undefined ? 0 : Number(match[11]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 60 || offsetHours > 23 || offsetMinutes > 59) return undefined;
  const daysInMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day < 1 || day > daysInMonth) return undefined;
  const sign = match[9] === "-" ? -1 : 1;
  const utc = Date.UTC(year, month - 1, day, hour, minute, second) / 1000;
  return utc - sign * (offsetHours * 3600 + offsetMinutes * 60);
}

/**
 * Leniently parse a revocation notice: a JSON object with a non-empty string
 * `grant_id`; `revoked_at` absent, null, an integer, or an RFC 3339 string;
 * `reason` absent, null, or a string; unknown members ignored. Throws
 * `revocation_invalid` (400).
 */
export function parseRevocation(value: unknown): RevocationNotice {
  const invalid = (): never => {
    throw new ResourceError("revocation_invalid", "invalid revocation notice");
  };
  if (!isObject(value) || typeof value.grant_id !== "string" || value.grant_id === "") invalid();
  const notice = value as Record<string, unknown>;
  let revokedAt: number | null = null;
  const raw = notice.revoked_at;
  if (raw !== undefined && raw !== null) {
    if (Number.isSafeInteger(raw)) revokedAt = raw as number;
    else if (typeof raw === "string") revokedAt = rfc3339Seconds(raw) ?? invalid();
    else invalid();
  }
  const reason = notice.reason;
  if (reason !== undefined && reason !== null && typeof reason !== "string") invalid();
  return { grantId: notice.grant_id as string, revokedAt, reason: (reason as string | null | undefined) ?? null };
}

/**
 * The revocation callback. Order: `POST` (else 405), callback credential
 * (401, before the body is read), body at most 16 KiB (413), lenient parsing
 * (400 `revocation_invalid`), then the optional hook; 204 once it returns. A
 * hook failure answers 503 so the authority retries.
 */
export function revocationHandler(
  config: ResourceConfig,
  onRevocation?: (notice: RevocationNotice) => void | Promise<void>,
): CallbackHandler {
  return async (request) => {
    try {
      if (request.method !== "POST") throw new ResourceError("method_not_allowed");
      checkCallback(config, request.headers);
      const body = await readBody(request.body, MAX_REVOCATION_BODY, "revocation_too_large");
      let value: JsonValue;
      try {
        value = parseStrictJson(body);
      } catch {
        throw new ResourceError("revocation_invalid", "invalid revocation notice");
      }
      const notice = parseRevocation(value);
      if (onRevocation) {
        try {
          await onRevocation(notice);
        } catch {
          throw new ResourceError("revocation_unavailable", "revocation hook failed");
        }
      }
      return { status: 204, headers: { "cache-control": "no-store" } };
    } catch (error) {
      if (!(error instanceof ResourceError)) return failure(new ResourceError("revocation_unavailable"));
      return failure(error, error.category === "method_not_allowed" ? { allow: "POST" } : {});
    }
  };
}
