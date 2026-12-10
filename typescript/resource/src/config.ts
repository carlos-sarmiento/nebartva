import { X509Certificate } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { isAbsolute } from "node:path";
import { parseDuration } from "./duration.ts";
import { ResourceError } from "./errors.ts";
import { isObject } from "./json.ts";
import { SERVICE_ID } from "./principal.ts";

const INSPECT = Symbol.for("nodejs.util.inspect.custom");
const REDACTED = "[redacted]";
const KEYS = new Set([
  "authority_url",
  "service_id",
  "service_token",
  "service_token_file",
  "validation_token",
  "validation_token_file",
  "timeout",
  "ca_file",
]);
/** The largest `ca_file`. */
export const MAX_CA_FILE_BYTES = 1024 * 1024;
const PEM_CERTIFICATE = /-----BEGIN CERTIFICATE-----\r?\n([\s\S]*?)-----END CERTIFICATE-----/g;
/** 32 to 4096 visible ASCII characters. */
const TOKEN = /^[\x21-\x7e]{32,4096}$/;
export const DEFAULT_TIMEOUT = "5s";
export const MAX_TIMEOUT_MS = 30_000;

/** A secret string that is redacted from every string, debug, and JSON representation. */
export class Secret {
  readonly #value: string;
  constructor(value: string) {
    this.#value = value;
  }
  /** The secret value. Never log it. */
  reveal(): string {
    return this.#value;
  }
  toString(): string {
    return REDACTED;
  }
  toJSON(): string {
    return REDACTED;
  }
  [INSPECT](): string {
    return REDACTED;
  }
}

/** The validated `nebartva` block. Frozen; secrets are redacted. */
export class ResourceConfig {
  readonly authorityUrl: string;
  readonly serviceId: string;
  readonly serviceToken: Secret;
  readonly validationToken: Secret;
  readonly timeoutMs: number;
  /** The `ca_file` path, when set. */
  readonly caFile: string | undefined;
  /** The `ca_file` PEM text, read once at load: extra roots added to the defaults. */
  readonly caPem: string | undefined;

  constructor(fields: {
    authorityUrl: string;
    serviceId: string;
    serviceToken: string | Secret;
    validationToken: string | Secret;
    timeoutMs: number;
    caFile?: string;
    caPem?: string;
  }) {
    this.authorityUrl = fields.authorityUrl;
    this.serviceId = fields.serviceId;
    this.serviceToken = fields.serviceToken instanceof Secret ? fields.serviceToken : new Secret(fields.serviceToken);
    this.validationToken =
      fields.validationToken instanceof Secret ? fields.validationToken : new Secret(fields.validationToken);
    this.timeoutMs = fields.timeoutMs;
    this.caFile = fields.caFile;
    this.caPem = fields.caPem;
    Object.freeze(this);
  }

  /** An authority endpoint: the URL with one trailing `/` removed, then the path. */
  endpoint(path: string): string {
    return this.authorityUrl.replace(/\/$/, "") + path;
  }

  toJSON(): Record<string, unknown> {
    return {
      authority_url: this.authorityUrl,
      service_id: this.serviceId,
      service_token: REDACTED,
      validation_token: REDACTED,
      timeout_ms: this.timeoutMs,
      ...(this.caFile !== undefined ? { ca_file: this.caFile } : {}),
    };
  }
  toString(): string {
    return `ResourceConfig(${this.serviceId} at ${this.authorityUrl})`;
  }
  [INSPECT](): string {
    return this.toString();
  }
}

export interface LoadConfigOptions {
  /**
   * Read a token file. The default checks for a regular, non-empty file and
   * reads it as UTF-8 once at load. No owner or mode policy is applied.
   */
  readTokenFile?: (path: string) => string;
  /** Read `ca_file`; defaults to the same regular, non-empty file check. */
  readCaFile?: (path: string) => string;
}

function invalid(message: string): never {
  throw new ResourceError("config_invalid", message);
}

function defaultReadTokenFile(path: string): string {
  const stat = statSync(path);
  if (!stat.isFile()) invalid("token file is not a regular file");
  if (stat.size === 0) invalid("token file is empty");
  return readFileSync(path, "utf8");
}

/**
 * Validate `ca_file` contents: at most 1 MiB of PEM holding at least one
 * `CERTIFICATE` block, every one of which parses as an X.509 certificate.
 */
export function checkCaPem(text: string): string {
  if (new TextEncoder().encode(text).length > MAX_CA_FILE_BYTES) invalid("ca_file is at most 1 MiB");
  const blocks = [...text.matchAll(PEM_CERTIFICATE)];
  if (blocks.length === 0) invalid("ca_file must hold PEM CERTIFICATE blocks");
  for (const block of blocks) {
    try {
      new X509Certificate(block[0]);
    } catch {
      invalid("ca_file must hold PEM CERTIFICATE blocks");
    }
  }
  return text;
}

function caFile(mapping: Record<string, unknown>, options: LoadConfigOptions): { caFile?: string; caPem?: string } {
  if (!Object.hasOwn(mapping, "ca_file")) return {};
  const path = mapping.ca_file;
  if (typeof path !== "string" || !isAbsolute(path)) return invalid("ca_file must be an absolute path");
  let text: unknown;
  try {
    text = (options.readCaFile ?? defaultReadTokenFile)(path);
  } catch {
    return invalid("ca_file cannot be read");
  }
  if (typeof text !== "string" || text === "") return invalid("ca_file must be a regular, non-empty file");
  return { caFile: path, caPem: checkCaPem(text) };
}

function validAuthorityUrl(value: unknown): string {
  if (typeof value !== "string") return invalid("authority_url is required");
  // WHATWG URL parsing would turn `https:///v1` into host `v1`; require the authority literally.
  if (!/^https:\/\/[^/?#\\]/i.test(value)) return invalid("authority_url must be an https URL with a host");
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return invalid("authority_url is not a URL");
  }
  const authority = value.slice("https://".length).split(/[/?#]/, 1)[0]!;
  if (url.protocol !== "https:" || !url.hostname || authority.includes("@") || url.username || url.password) {
    return invalid("authority_url must be https without credentials");
  }
  if (url.search || url.hash || value.includes("?") || value.includes("#")) {
    return invalid("authority_url must not carry a query or fragment");
  }
  return value;
}

function token(mapping: Record<string, unknown>, key: string, options: LoadConfigOptions): string {
  const fileKey = `${key}_file`;
  const inline = Object.hasOwn(mapping, key);
  const file = Object.hasOwn(mapping, fileKey);
  if (inline === file) invalid(`exactly one of ${key} and ${fileKey} is required`);
  let value: unknown;
  if (inline) {
    value = mapping[key];
  } else {
    const path = mapping[fileKey];
    if (typeof path !== "string" || !isAbsolute(path)) invalid(`${fileKey} must be an absolute path`);
    try {
      value = (options.readTokenFile ?? defaultReadTokenFile)(path);
    } catch (error) {
      if (error instanceof ResourceError) throw error;
      invalid(`${fileKey} cannot be read`);
    }
    if (typeof value !== "string") invalid(`${fileKey} cannot be read`);
    // One trailing LF or CRLF is removed; nothing else is trimmed.
    value = value.endsWith("\r\n") ? value.slice(0, -2) : value.endsWith("\n") ? value.slice(0, -1) : value;
  }
  if (typeof value !== "string" || !TOKEN.test(value)) invalid(`${key} must be 32 to 4096 visible ASCII characters`);
  return value;
}

/**
 * Load the `nebartva` block from a decoded YAML mapping. Unknown keys
 * (including the retired `timeout_seconds`) are errors. Throws
 * `config_invalid`; the message never contains a secret.
 */
export function loadConfig(mapping: unknown, options: LoadConfigOptions = {}): ResourceConfig {
  if (!isObject(mapping)) invalid("the nebartva block must be a mapping");
  for (const key of Object.keys(mapping)) if (!KEYS.has(key)) invalid(`unknown key ${JSON.stringify(key)}`);
  const authorityUrl = validAuthorityUrl(mapping.authority_url);
  const serviceId = mapping.service_id;
  if (typeof serviceId !== "string" || !SERVICE_ID.test(serviceId)) invalid("service_id is invalid");
  let timeoutMs: number;
  try {
    timeoutMs = parseDuration(Object.hasOwn(mapping, "timeout") ? mapping.timeout : DEFAULT_TIMEOUT);
  } catch {
    return invalid("timeout must be a duration such as 5s");
  }
  if (timeoutMs <= 0 || timeoutMs > MAX_TIMEOUT_MS) invalid("timeout must be above 0s and at most 30s");
  return new ResourceConfig({
    authorityUrl,
    serviceId,
    serviceToken: token(mapping, "service_token", options),
    validationToken: token(mapping, "validation_token", options),
    timeoutMs,
    ...caFile(mapping, options),
  });
}
