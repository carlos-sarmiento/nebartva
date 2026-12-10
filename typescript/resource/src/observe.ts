import { createHash } from "node:crypto";
import { ResourceError } from "./errors.ts";
import type { HeaderInput, ObservedRequest, RequestFacts } from "./types.ts";

/** The attestation header. */
export const ATTESTATION_HEADER = "nebartva-request";
/** Largest accepted attestation; a relayed attestation may reach 32 KiB. */
export const MAX_ATTESTATION_BYTES = 64 * 1024;
const SELECTED_HEADERS = ["content-type", "idempotency-key"] as const;
/** Credentials refused alongside an attestation with `rejectOtherCredentials`. */
export const OTHER_CREDENTIALS: readonly string[] = Object.freeze(["authorization", "cookie", "agent-session"]);
const encoder = new TextEncoder();
export const MAX_PATH_QUERY = 4096;
export const MAX_HEADER_VALUE = 512;
export const MAX_IDEMPOTENCY_KEY = 256;
const METHOD = /^[A-Z]{1,16}$/;
/** Visible ASCII, no fragment, and every `%` starts an escape. */
const PATH_QUERY = /^\/(?:[\x21-\x22\x24\x26-\x7e]|%[0-9A-Fa-f]{2})*$/;
const DIGEST = /^[A-Za-z0-9_-]{43}$/;
/** The digest of an empty body. */
export const EMPTY_SHA256 = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU";

/** Unpadded base64url SHA-256 of the exact bytes. */
export function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("base64url");
}

/** Whether a value is a canonical unpadded base64url SHA-256 digest. */
export function isDigest(value: unknown): value is string {
  return typeof value === "string" && DIGEST.test(value) && Buffer.from(value, "base64url").toString("base64url") === value;
}

/** Every value of a header, in received order; names compare case-insensitively. */
export function headerValues(headers: HeaderInput, name: string): string[] {
  const wanted = name.toLowerCase();
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    const value = headers.get(wanted);
    return value === null ? [] : [value];
  }
  if (Array.isArray(headers)) {
    const values: string[] = [];
    if (headers.length > 0 && typeof headers[0] === "string") {
      const flat = headers as readonly string[];
      for (let i = 0; i + 1 < flat.length; i += 2) {
        if (flat[i]!.toLowerCase() === wanted) values.push(flat[i + 1]!);
      }
      return values;
    }
    for (const pair of headers as ReadonlyArray<readonly [string, string]>) {
      if (pair[0].toLowerCase() === wanted) values.push(pair[1]);
    }
    return values;
  }
  const values: string[] = [];
  for (const [key, value] of Object.entries(headers as Record<string, string | readonly string[] | undefined>)) {
    if (key.toLowerCase() !== wanted || value === undefined) continue;
    if (typeof value === "string") values.push(value);
    else values.push(...value);
  }
  return values;
}

/**
 * The single value of a header, or undefined when absent. A repeated, empty,
 * or padded value is `headers_invalid` (401).
 */
export function uniqueHeader(headers: HeaderInput, name: string): string | undefined {
  const values = headerValues(headers, name);
  if (values.length === 0) return undefined;
  const value = values[0]!;
  if (values.length > 1 || value === "" || value !== value.trim()) {
    throw new ResourceError("headers_invalid", "invalid authentication headers");
  }
  return value;
}

export interface ObserveOptions {
  /** Replaces the `Nebartva-Request` header, which is then ignored. */
  attestation?: string;
  /** Refuse `Authorization`, `Cookie`, or `Agent-Session` alongside the attestation (401). */
  rejectOtherCredentials?: boolean;
}

/**
 * The exactly-one, non-empty attestation (or the explicit one), passed on
 * byte for byte and never decoded. Missing or empty is `attestation_required`;
 * then refused other credentials, a repeated, padded, comma-joined, or
 * over-64-KiB attestation are `headers_invalid`.
 */
export function attestationOf(headers: HeaderInput, options: ObserveOptions = {}): string {
  let attestation: string | undefined;
  if (options.attestation !== undefined) {
    if (options.attestation === "") throw new ResourceError("attestation_required", "Nebartva request attestation required");
    attestation = options.attestation;
  } else {
    attestation = uniqueHeader(headers, ATTESTATION_HEADER);
    if (attestation === undefined) throw new ResourceError("attestation_required", "Nebartva request attestation required");
  }
  if (options.rejectOtherCredentials && OTHER_CREDENTIALS.some((name) => headerValues(headers, name).length > 0)) {
    throw new ResourceError("headers_invalid", "other credentials may not accompany a Nebartva attestation");
  }
  // A Fetch Headers object joins repeated values with ", "; a compact JWS has no comma.
  if (
    attestation.includes(",") ||
    attestation !== attestation.replace(/^[ \t]+|[ \t]+$/g, "") ||
    encoder.encode(attestation).length > MAX_ATTESTATION_BYTES
  ) {
    throw new ResourceError("headers_invalid", "invalid authentication headers");
  }
  return attestation;
}

/**
 * The raw request target: path then `?` and the raw query, with an empty
 * query dropped. An absolute-form target keeps only its path and query.
 */
export function normalizeTarget(target: string): string {
  let value = target;
  const absolute = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/.exec(value);
  if (absolute) value = value.slice(absolute[0].length) || "/";
  if (value.endsWith("?")) value = value.slice(0, -1);
  return value;
}

/**
 * `path` with the mount prefix the application is mounted under removed, the
 * one rule every package shares. An absent, empty, or `/` prefix names no
 * mount and leaves `path` alone. Otherwise the prefix is reduced to one
 * leading `/` with no trailing `/`: `path` equal to it routes to `/`, a `/`
 * after it strips the prefix, and anything else is a wiring mismatch that
 * leaves `path` unchanged rather than a client error, so `/opsmcp` under
 * prefix `/ops` routes as `/opsmcp`. The prefix is deployment configuration:
 * never pass one read from a client header.
 */
export function stripMountPrefix(path: string, mountPrefix?: string): string {
  if (mountPrefix === undefined || mountPrefix === "" || mountPrefix === "/") return path;
  const prefix = "/" + mountPrefix.replace(/^\/+/, "").replace(/\/+$/, "");
  if (path === prefix) return "/";
  if (path.startsWith(prefix) && path[prefix.length] === "/") return path.slice(prefix.length);
  return path;
}

/** The decoded routing path: `facts.path` or the raw target, minus the mount prefix. */
export function routingPath(facts: Pick<RequestFacts, "target" | "path" | "mountPrefix">): string {
  const path =
    facts.path !== undefined
      ? facts.path
      : (() => {
          const raw = normalizeTarget(facts.target).split("?", 1)[0]!;
          try {
            return decodeURIComponent(raw);
          } catch {
            return raw;
          }
        })();
  return stripMountPrefix(path, facts.mountPrefix);
}

/** The body digest of request facts: precomputed, or computed from the exact bytes. */
export function bodyDigest(facts: Pick<RequestFacts, "body" | "bodySha256">): string {
  if (facts.bodySha256 !== undefined) {
    if (facts.body !== undefined && facts.body.length > 0) throw new TypeError("request facts carry both body and bodySha256");
    if (!isDigest(facts.bodySha256)) throw new ResourceError("request_invalid", "invalid body digest");
    return facts.bodySha256;
  }
  return sha256(facts.body ?? new Uint8Array(0));
}

/**
 * Extract the attestation and build the observed request from the facts the
 * service actually received. Pure. Throws `attestation_required` or
 * `headers_invalid` (401), or `request_invalid` (400) for a binding the
 * authority would refuse (method, target, header length, digest).
 */
export function observe(facts: RequestFacts, options: ObserveOptions = {}): { attestation: string; observed: ObservedRequest } {
  const attestation = attestationOf(facts.headers, options);
  const headers: Record<string, string> = {};
  for (const name of SELECTED_HEADERS) {
    const value = uniqueHeader(facts.headers, name);
    if (value !== undefined) headers[name] = value;
  }
  const observed: ObservedRequest = {
    method: facts.method,
    path_query: normalizeTarget(facts.target),
    headers,
    body_sha256: bodyDigest(facts),
  };
  const key = headers["idempotency-key"];
  if (key !== undefined) observed.idempotency_key = key;
  // A binding the authority would refuse never reaches it.
  if (
    !METHOD.test(observed.method) ||
    observed.path_query.length > MAX_PATH_QUERY ||
    !PATH_QUERY.test(observed.path_query) ||
    Object.values(headers).some((value) => value.length > MAX_HEADER_VALUE || /[\r\n]/.test(value)) ||
    (key !== undefined && key.length > MAX_IDEMPOTENCY_KEY)
  ) {
    throw new ResourceError("request_invalid", "the request binding fails local validation");
  }
  return { attestation, observed };
}
