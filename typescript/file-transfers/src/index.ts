import { createHash } from "node:crypto";

export const EXTENSION_ID = "pw.oripoto/file-transfers";
export const CHUNK_SIZE_BYTES = 8388608;
export const TRANSFER_TTL_SECONDS = 1800;
export const ATTESTATION_TTL_SECONDS = 30;
export const EMPTY_SHA256 = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU";
export const STATES = [
  "reserved",
  "receiving",
  "preparing",
  "ready",
  "claimed",
  "consumed",
  "released",
  "expired",
  "failed",
] as const;
export type TransferState = (typeof STATES)[number];
export type Direction = "upload" | "download";
export interface TransferError {
  code: string;
  message: string;
  retryable: boolean;
}
export interface TransferDescriptor {
  transfer_id: string;
  service_id: string;
  direction: Direction;
  status: TransferState;
  filename: string;
  mime_type: string;
  size_bytes: number | null;
  sha256: string | null;
  expires_at: number;
  url: string;
  chunk_size_bytes: typeof CHUNK_SIZE_BYTES;
  error?: TransferError;
}
export interface PrepareUploadInput {
  operation: string;
  context: Record<string, unknown>;
  filename: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
}
export interface SigningInput {
  server: string;
  method: "GET" | "PUT" | "POST";
  path_query: string;
  content_type: string;
  body_sha256: string;
  idempotency_key?: string;
}
export interface ResourceCapabilities {
  role: "resource";
  upload: boolean;
  download: boolean;
  auth: "nebartva-request";
  chunkSizeBytes: typeof CHUNK_SIZE_BYTES;
  maxFileBytes: number;
  tools: { prepareUpload?: string; status: string; release: string };
}
export interface GatewayCapabilities {
  role: "gateway";
  discoveryTool: string;
  signerTool: string;
}
export type ToolKind =
  | "prepare-upload"
  | "status"
  | "release"
  | "produces-download"
  | "consumes-upload";
export interface ToolMetadata {
  kind: ToolKind | ["produces-download", "consumes-upload"];
}
export class ContractError extends Error {
  readonly code = "invalid_argument";
  constructor(message: string) {
    super(message);
    this.name = "ContractError";
  }
}
function fail(message: string): never {
  throw new ContractError(message);
}
function object(value: unknown, name: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    fail(`${name} must be an object`);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null)
    fail(`${name} must be a plain object`);
  return value as Record<string, unknown>;
}
function keys(
  value: Record<string, unknown>,
  required: string[],
  optional: string[] = [],
): void {
  for (const key of required)
    if (!Object.hasOwn(value, key)) fail(`missing ${key}`);
  for (const key of Object.keys(value))
    if (!required.includes(key) && !optional.includes(key))
      fail(`unknown field ${key}`);
}
function string(value: unknown, name: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    /[\p{Cc}\uD800-\uDFFF]/u.test(value)
  )
    fail(`${name} must be a nonempty string`);
  return value;
}
function integer(value: unknown, name: string, minimum = 0): number {
  if (!Number.isSafeInteger(value) || (value as number) < minimum)
    fail(`${name} must be a safe integer >= ${minimum}`);
  return value as number;
}
function bool(value: unknown, name: string): boolean {
  if (typeof value !== "boolean") fail(`${name} must be boolean`);
  return value;
}
const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
const UUID_RE = new RegExp(`^${UUID}$`);
export function validateDigest(value: unknown): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value))
    fail("sha256 must be canonical unpadded base64url");
  const bytes = Buffer.from(value, "base64url");
  if (bytes.length !== 32 || bytes.toString("base64url") !== value)
    fail("sha256 must encode exactly 32 bytes canonically");
  return value;
}
export function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("base64url");
}
export function validateFilename(value: unknown): string {
  const result = string(value, "filename");
  if (
    [...result].length > 255 ||
    result === "." ||
    result === ".." ||
    /[\p{Cc}/\\]/u.test(result) ||
    /[\uD800-\uDFFF]/u.test(result)
  )
    fail("invalid filename");
  return result;
}
const TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
export function validateMimeType(value: unknown): string {
  const result = string(value, "mime_type");
  if (!new RegExp(`^${TOKEN}/${TOKEN}$`).test(result))
    fail("mime_type must be a media type without parameters");
  return result;
}
export function validateOrigin(value: unknown): string {
  const result = string(value, "origin");
  let url: URL;
  try {
    url = new URL(result);
  } catch {
    fail("invalid HTTPS origin");
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    !/^https:\/\/[^/?#\\\s]+$/.test(result) ||
    !url.hostname
  )
    fail("origin must be an exact HTTPS origin");
  return result;
}
export function validateDescriptor(
  value: unknown,
  expectedOrigin?: string,
): TransferDescriptor {
  const v = object(value, "descriptor");
  keys(
    v,
    [
      "transfer_id",
      "service_id",
      "direction",
      "status",
      "filename",
      "mime_type",
      "size_bytes",
      "sha256",
      "expires_at",
      "url",
      "chunk_size_bytes",
    ],
    ["error"],
  );
  if (!UUID_RE.test(string(v.transfer_id, "transfer_id")))
    fail("transfer_id must be a canonical lowercase UUID");
  string(v.service_id, "service_id");
  if (v.direction !== "upload" && v.direction !== "download")
    fail("invalid direction");
  if (!STATES.includes(v.status as TransferState))
    fail("invalid transfer status");
  if (v.direction === "upload" && v.status === "preparing")
    fail("uploads cannot be preparing");
  if (
    v.direction === "download" &&
    ["reserved", "receiving", "claimed", "consumed"].includes(
      v.status as string,
    )
  )
    fail("invalid download state");
  validateFilename(v.filename);
  validateMimeType(v.mime_type);
  if (v.size_bytes === null) {
    if (
      v.direction !== "download" ||
      !["preparing", "failed", "released", "expired"].includes(
        v.status as string,
      )
    )
      fail("null size requires an unfinished download");
  } else integer(v.size_bytes, "size_bytes");
  if (v.sha256 === null) {
    if (
      v.direction !== "download" ||
      !["preparing", "failed", "released", "expired"].includes(
        v.status as string,
      )
    )
      fail("null hash requires an unfinished download");
  } else validateDigest(v.sha256);
  integer(v.expires_at, "expires_at");
  if (v.chunk_size_bytes !== CHUNK_SIZE_BYTES) fail("invalid chunk size");
  const rawURL = string(v.url, "url");
  let url: URL;
  try {
    url = new URL(rawURL);
  } catch {
    fail("invalid content URL");
  }
  const rawOrigin = rawURL.match(/^https:\/\/[^/?#]+/)?.[0];
  validateOrigin(rawOrigin);
  if (rawURL !== `${rawOrigin}/mcp/transfers/${v.transfer_id}/content`)
    fail("content URL must use the exact canonical transfer route");
  if (
    expectedOrigin !== undefined &&
    rawOrigin !== validateOrigin(expectedOrigin)
  )
    fail("untrusted transfer origin");
  if (v.status === "failed") validateError(v.error);
  else if (Object.hasOwn(v, "error"))
    fail("error is only valid for failed transfers");
  return v as unknown as TransferDescriptor;
}
export function validatePrepareUpload(
  value: unknown,
  operations?: ReadonlySet<string>,
): PrepareUploadInput {
  const v = object(value, "prepare upload");
  keys(v, [
    "operation",
    "context",
    "filename",
    "mime_type",
    "size_bytes",
    "sha256",
  ]);
  const operation = string(v.operation, "operation");
  if (operations && !operations.has(operation)) fail("unknown operation");
  object(v.context, "context"); // Domain adapter must enforce its own strict context schema.
  validateFilename(v.filename);
  validateMimeType(v.mime_type);
  integer(v.size_bytes, "size_bytes");
  validateDigest(v.sha256);
  return v as unknown as PrepareUploadInput;
}
export function validateResourceCapabilities(
  value: unknown,
): ResourceCapabilities {
  const v = object(value, "resource capabilities");
  keys(v, [
    "role",
    "upload",
    "download",
    "auth",
    "chunkSizeBytes",
    "maxFileBytes",
    "tools",
  ]);
  if (
    v.role !== "resource" ||
    v.auth !== "nebartva-request" ||
    v.chunkSizeBytes !== CHUNK_SIZE_BYTES
  )
    fail("invalid resource capabilities");
  bool(v.upload, "upload");
  bool(v.download, "download");
  integer(v.maxFileBytes, "maxFileBytes");
  const tools = object(v.tools, "tools");
  keys(
    tools,
    v.upload ? ["prepareUpload", "status", "release"] : ["status", "release"],
  );
  for (const [key, value] of Object.entries(tools)) string(value, key);
  return v as unknown as ResourceCapabilities;
}
export function validateGatewayCapabilities(
  value: unknown,
): GatewayCapabilities {
  const v = object(value, "gateway capabilities");
  keys(v, ["role", "discoveryTool", "signerTool"]);
  if (v.role !== "gateway") fail("invalid gateway role");
  string(v.discoveryTool, "discoveryTool");
  string(v.signerTool, "signerTool");
  return v as unknown as GatewayCapabilities;
}
export function validateToolMetadata(value: unknown): ToolMetadata {
  const v = object(value, "tool metadata");
  keys(v, ["kind"]);
  if (Array.isArray(v.kind)) {
    if (
      v.kind.length !== 2 ||
      v.kind[0] !== "produces-download" ||
      v.kind[1] !== "consumes-upload"
    )
      fail("invalid combined tool kind");
  } else if (
    ![
      "prepare-upload",
      "status",
      "release",
      "produces-download",
      "consumes-upload",
    ].includes(v.kind as string)
  )
    fail("invalid tool kind");
  return v as unknown as ToolMetadata;
}
export interface TransferRoute {
  transferId: string;
  kind: "content" | "chunk" | "complete";
  chunkIndex?: number;
  offset?: number;
  length?: number;
}
export function parseTransferRoute(
  method: string,
  pathQuery: string,
): TransferRoute {
  const match = new RegExp(
    `^/mcp/transfers/(${UUID})/(content|complete|chunks/(0|[1-9][0-9]*))(?:\\?offset=(0|[1-9][0-9]*)&length=([1-9][0-9]*))?$`,
  ).exec(pathQuery);
  if (!match || match[0] !== pathQuery)
    fail("invalid canonical transfer route");
  const [, transferId, endpoint, index, offset, length] = match;
  if (endpoint === "content") {
    if (method !== "GET" && method !== "PUT") fail("invalid content method");
    if (method === "PUT" && offset !== undefined)
      fail("upload query is forbidden");
    if (offset !== undefined)
      return {
        transferId,
        kind: "content",
        offset: integer(Number(offset), "offset"),
        length: integer(Number(length), "length", 1),
      };
    return { transferId, kind: "content" };
  }
  if (offset !== undefined) fail("query forbidden");
  if (endpoint === "complete") {
    if (method !== "POST") fail("completion requires POST");
    return { transferId, kind: "complete" };
  }
  if (method !== "PUT") fail("chunks require PUT");
  return {
    transferId,
    kind: "chunk",
    chunkIndex: integer(Number(index), "chunk index"),
  };
}
export function validateSigningInput(
  value: unknown,
  access: "read" | "read_write" = "read_write",
): SigningInput {
  const v = object(value, "signing input");
  keys(
    v,
    ["server", "method", "path_query", "content_type", "body_sha256"],
    ["idempotency_key"],
  );
  string(v.server, "server");
  const route = parseTransferRoute(
    string(v.method, "method"),
    string(v.path_query, "path_query"),
  );
  if (access !== "read" && access !== "read_write")
    fail("invalid transport access");
  if (access === "read" && v.method !== "GET")
    fail("read-only registration cannot sign writes");
  if (typeof v.content_type !== "string")
    fail("invalid content_type header value");
  validateDigest(v.body_sha256);
  if (
    (v.method === "GET" || route.kind === "complete") &&
    v.body_sha256 !== EMPTY_SHA256
  )
    fail("empty request must use empty-body digest");
  if (Object.hasOwn(v, "idempotency_key")) {
    const key = string(v.idempotency_key, "idempotency_key");
    if (
      key.length > 256 ||
      /[^\x20-\x7e]|,/.test(key) ||
      key.startsWith(" ") ||
      key.endsWith(" ")
    )
      fail("invalid idempotency key");
  }
  return v as unknown as SigningInput;
}
export function validateError(value: unknown): TransferError {
  const v = object(value, "error");
  keys(v, ["code", "message", "retryable"]);
  const code = string(v.code, "code");
  string(v.message, "message");
  bool(v.retryable, "retryable");
  if (
    ![
      "invalid_argument",
      "unauthenticated",
      "permission_denied",
      "not_found",
      "transfer_not_ready",
      "transfer_in_use",
      "conflict",
      "transfer_expired",
      "too_large",
      "quota_exceeded",
      "unavailable",
    ].includes(code)
  )
    fail("invalid error code");
  if (v.retryable !== (code === "quota_exceeded" || code === "unavailable"))
    fail("invalid retryable flag");
  return v as unknown as TransferError;
}

export function validateCapabilities(
  value: unknown,
): ResourceCapabilities | GatewayCapabilities {
  const v = object(value, "capabilities");
  return v.role === "resource"
    ? validateResourceCapabilities(v)
    : validateGatewayCapabilities(v);
}
export function validateLifecycleInput(value: unknown): {
  transfer_id: string;
} {
  const v = object(value, "lifecycle input");
  keys(v, ["transfer_id"]);
  if (!UUID_RE.test(string(v.transfer_id, "transfer_id")))
    fail("invalid transfer_id");
  return v as { transfer_id: string };
}
export function validateErrorEnvelope(value: unknown): {
  error: TransferError;
} {
  const v = object(value, "error envelope");
  keys(v, ["error"]);
  validateError(v.error);
  return v as unknown as { error: TransferError };
}
export interface SigningResponse {
  url: string;
  header_name: "Nebartva-Request";
  attestation: string;
  expires_at: number;
}
export function validateSigningResponse(
  value: unknown,
  expectedOrigin?: string,
): SigningResponse {
  const v = object(value, "signing response");
  keys(v, ["url", "header_name", "attestation", "expires_at"]);
  const rawURL = string(v.url, "url");
  let url: URL;
  try {
    url = new URL(rawURL);
  } catch {
    fail("invalid signed URL");
  }
  const rawOrigin = rawURL.match(/^https:\/\/[^/?#]+/)?.[0];
  validateOrigin(rawOrigin);
  if (
    rawURL !== rawOrigin + url.pathname + url.search ||
    url.username ||
    url.password ||
    url.hash
  )
    fail("noncanonical signed URL");
  if (
    expectedOrigin !== undefined &&
    rawOrigin !== validateOrigin(expectedOrigin)
  )
    fail("untrusted signed origin");
  const path = rawURL.slice(rawOrigin!.length);
  const method = path.includes("/chunks/")
    ? "PUT"
    : path.endsWith("/complete")
      ? "POST"
      : "GET";
  parseTransferRoute(method, path);
  if (v.header_name !== "Nebartva-Request") fail("invalid attestation header");
  if (/[^\x21-\x7e]/.test(string(v.attestation, "attestation")))
    fail("invalid attestation header value");
  integer(v.expires_at, "expires_at");
  return v as unknown as SigningResponse;
}
export interface FileService {
  server: string;
  service_id: string;
  origin: string;
  access: "read" | "read_write";
  capabilities: ResourceCapabilities;
}
export function validateFileServices(value: unknown): {
  services: FileService[];
  unavailable: string[];
} {
  const v = object(value, "file services");
  keys(v, ["services", "unavailable"]);
  if (!Array.isArray(v.services) || !Array.isArray(v.unavailable))
    fail("services and unavailable must be arrays");
  const aliases: string[] = [];
  for (const rawService of v.services) {
    const service = object(rawService, "service");
    keys(service, ["server", "service_id", "origin", "access", "capabilities"]);
    aliases.push(string(service.server, "server"));
    string(service.service_id, "service_id");
    validateOrigin(service.origin);
    if (service.access !== "read" && service.access !== "read_write")
      fail("invalid service access");
    const capabilities = validateResourceCapabilities(service.capabilities);
    if (service.access === "read" && capabilities.upload)
      fail("read-only service advertises upload");
  }
  const unavailable = v.unavailable.map((value) =>
    string(value, "unavailable alias"),
  );
  for (const list of [aliases, unavailable]) {
    for (let i = 1; i < list.length; i++)
      if (list[i - 1] >= list[i])
        fail("service aliases must be unique and sorted");
  }
  if (aliases.some((alias) => unavailable.includes(alias)))
    fail("service cannot be both available and unavailable");
  return v as unknown as { services: FileService[]; unavailable: string[] };
}

export { TransferStore, TransferFailure, DEFAULT_LIMITS } from "./store.ts";
export type {
  Authority,
  VerifiedAccess,
  Operation,
  OperationResolution,
  RequestBinding,
  StoreOptions,
  Limits,
  UploadReader,
  ConsumeOutcome,
  JsonObject,
} from "./store.ts";
