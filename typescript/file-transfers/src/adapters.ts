import type { Hono, Context, Env } from "hono";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  EXTENSION_ID,
  CHUNK_SIZE_BYTES,
  EMPTY_SHA256,
  ContractError,
  validateSigningInput,
  validateResourceCapabilities,
  validateLifecycleInput,
  parseTransferRoute,
  sha256,
} from "./index.ts";
import type { ResourceCapabilities } from "./index.ts";
import { TransferStore, TransferFailure } from "./store.ts";
import type { RequestBinding } from "./store.ts";

export const USAGE_URI = "skill://nebartva/file-transfers";
/** The companion usage text, identical in every language. */
export const USAGE_MARKDOWN = "# Nebartva file transfers\n\nMCP carries metadata and domain operations. Full-file bytes move over attested\nHTTPS directly between your machine and the resource service.\n\nFor uploads, call files_prepare_upload with the exact operation/context,\nfilename, media type, byte count and canonical unpadded base64url SHA-256.\nSave the descriptor as transfer.json and run:\n\n    nebartva-http upload --metadata transfer.json --file source\n\nThen call the consuming domain tool with transfer_id. Uploading performs no\nprovider effect. Never automatically retry an uncertain provider mutation.\n\nFor downloads, call the domain read/export tool and save result_transfer.\nPoll files_transfer_status while preparing, then run:\n\n    nebartva-http download --metadata transfer.json --file destination\n\nIt verifies the file, then releases the transfer itself. Call\nfiles_release_transfer only after downloading another way or with --keep, and\nfor an upload you abandon. Native previews remain supported; full files never\ntravel inside MCP arguments or results.\nToken clients add --auth ilekun --ilekun-url URL --ilekun-token-file PATH\n--server ALIAS. The private token file is sent only to Ilekun. Never publish\nsignatures or credentials. Local signing remains the default.\n";
function commonFailure(error: unknown): TransferFailure {
  if (error instanceof TransferFailure) return error;
  if (error instanceof ContractError)
    return new TransferFailure("invalid_argument", error.message);
  return new TransferFailure("unavailable", "File transfer unavailable");
}
export function capabilities<Request>(
  store: TransferStore<Request>,
): ResourceCapabilities {
  const options = store.options;
  const upload =
    options.access !== "read" &&
    options.operations.some((operation) => operation.upload);
  return validateResourceCapabilities({
    role: "resource",
    upload,
    download: options.operations.some((operation) => operation.download),
    auth: "nebartva-request",
    chunkSizeBytes: CHUNK_SIZE_BYTES,
    maxFileBytes: store.limits.maxFileBytes,
    tools: {
      ...(upload ? { prepareUpload: "files_prepare_upload" } : {}),
      status: "files_transfer_status",
      release: "files_release_transfer",
    },
  });
}
export interface HonoAdapterOptions<Request> {
  /** Map trusted HTTP transport context to the service's authority request. */
  request(context: Context): Request;
  /** Preserve the exact ingress path/query, before URL normalization. */
  pathQuery(context: Context): string;
}
/** Upload bodies one registration holds in memory while their digest is authorized. */
export const MAX_BUFFERED_UPLOADS = 16;
/** Bound on an unauthorized body's arrival; it outlives its attestation anyway. */
export const UPLOAD_BUFFER_WINDOW_MS = 30_000;
/**
 * Read one bounded body before authorization so its digest can be checked.
 * Nothing about the transfer is consulted, so the bound and the outcome are
 * the same for every transfer ID.
 */
async function bufferBody(request: globalThis.Request): Promise<Uint8Array> {
  const declared = request.headers.get("Content-Length");
  if (declared && /^[0-9]+$/.test(declared) && Number(declared) > CHUNK_SIZE_BYTES)
    throw new TransferFailure("too_large", "Upload body exceeds one chunk");
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new TransferFailure("invalid_argument", "Upload body arrived too slowly"),
        ),
      UPLOAD_BUFFER_WINDOW_MS,
    );
  });
  try {
    while (true) {
      const next = await Promise.race([reader.read(), expired]);
      if (next.done) break;
      size += next.value.byteLength;
      if (size > CHUNK_SIZE_BYTES)
        throw new TransferFailure("too_large", "Upload body exceeds one chunk");
      parts.push(next.value);
    }
  } finally {
    clearTimeout(timer);
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  return Buffer.concat(parts);
}
function requireCredential(context: Context): void {
  const headers = context.req.raw.headers;
  const attestation = headers.get("Nebartva-Request");
  if (!attestation || attestation.includes(",") || /[\r\n]/.test(attestation))
    throw new TransferFailure(
      "unauthenticated",
      "Exactly one request attestation is required",
    );
  if (
    ["Authorization", "Proxy-Authorization", "Cookie", "Agent-Session"].some((name) =>
      headers.has(name),
    )
  )
    throw new TransferFailure(
      "unauthenticated",
      "Mixed credentials are forbidden",
    );
}
async function* source(bytes: Uint8Array): AsyncIterable<Uint8Array> {
  yield bytes;
}
async function* requestBody(
  request: globalThis.Request,
): AsyncIterable<Uint8Array> {
  if (!request.body) return;
  const reader = request.body.getReader();
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) return;
      yield next.value;
    }
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
function webStream(
  body: AsyncIterable<Uint8Array>,
): ReadableStream<Uint8Array> {
  const iterator = body[Symbol.asyncIterator]();
  return new ReadableStream({
    async pull(controller) {
      try {
        const next = await iterator.next();
        if (next.done) controller.close();
        else controller.enqueue(next.value);
      } catch (error) {
        controller.error(error);
      }
    },
    async cancel() {
      await iterator.return?.();
    },
  });
}
/**
 * Register one canonical route family; all state and authorization stay in the store.
 *
 * The authority compares the agent's signed body digest with the digest
 * observed here; nothing is read from the attestation. A whole-file PUT to a
 * known upload is bound to the digest reserved by files_prepare_upload, which
 * the agent also signed, and its streamed bytes are verified before any
 * effect. Other PUT bodies are at most one chunk: they are buffered and bound
 * to the digest of the bytes actually received.
 */
export function registerHono<Request, AppEnv extends Env = Env>(
  app: Hono<AppEnv>,
  store: TransferStore<Request>,
  options: HonoAdapterOptions<Request>,
): void {
  const limit = MAX_BUFFERED_UPLOADS;
  let buffering = 0;
  app.all("/mcp/transfers/*", async (context) => {
    try {
      requireCredential(context);
      if (context.req.raw.headers.has("Range"))
        throw new TransferFailure(
          "invalid_argument",
          "Range headers are not supported",
        );
      const method = context.req.method;
      const pathQuery = options.pathQuery(context);
      const route = parseTransferRoute(method, pathQuery);
      // A Fetch Headers object joins repeated values with ", ": one
      // Content-Type and Idempotency-Key at most, without a comma.
      for (const name of ["Content-Type", "Idempotency-Key"])
        if (context.req.raw.headers.get(name)?.includes(","))
          throw new TransferFailure("invalid_argument", "Repeated request header");
      let digest = EMPTY_SHA256;
      let buffered: Uint8Array | undefined;
      if (method === "PUT") {
        const reserved =
          route.kind === "content"
            ? store.reservedUploadDigest(route.transferId)
            : null;
        if (reserved !== null) digest = reserved;
        else {
          if (buffering >= limit)
            throw new TransferFailure("unavailable", "Upload capacity busy");
          buffering += 1;
          try {
            buffered = await bufferBody(context.req.raw);
          } finally {
            buffering -= 1;
          }
          digest = sha256(buffered);
        }
      }
      const binding = validateSigningInput({
        server: store.options.serviceId,
        method,
        path_query: pathQuery,
        content_type: context.req.raw.headers.get("Content-Type") ?? "",
        body_sha256: digest,
        ...(context.req.raw.headers.has("Idempotency-Key")
          ? { idempotency_key: context.req.raw.headers.get("Idempotency-Key") }
          : {}),
      }) as RequestBinding;
      // validateSigningInput also carries a server alias, which is not an observed HTTP field.
      const observed: RequestBinding = {
        method: binding.method,
        path_query: binding.path_query,
        content_type: binding.content_type,
        body_sha256: binding.body_sha256,
        ...(binding.idempotency_key
          ? { idempotency_key: binding.idempotency_key }
          : {}),
      };
      const request = options.request(context);
      if (method === "PUT") {
        const descriptor = await store.receive(
          request,
          observed,
          buffered ? source(buffered) : requestBody(context.req.raw),
        );
        return new Response(JSON.stringify(descriptor), {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          },
        });
      }
      if (method === "POST") {
        const descriptor = await store.complete(
          request,
          observed,
          requestBody(context.req.raw),
        );
        return new Response(JSON.stringify(descriptor), {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          },
        });
      }
      const download = await store.download(
        request,
        observed,
        context.req.raw.body ? requestBody(context.req.raw) : undefined,
      );
      return new Response(webStream(download.body), {
        status: 200,
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(download.sizeBytes),
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    } catch (error) {
      const failure = commonFailure(error);
      return new Response(JSON.stringify(failure.envelope()), {
        status: failure.status,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
          ...(failure.code === "transfer_not_ready"
            ? { "Retry-After": "2" }
            : {}),
        },
      });
    }
  });
}
export interface McpAdapterOptions<Request> {
  request(extra: unknown): Request;
}
function result(value: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(value) }],
    structuredContent: JSON.parse(JSON.stringify(value)) as Record<
      string,
      unknown
    >,
  };
}
/** Tool descriptions, identical in every language. */
export const TOOL_DESCRIPTIONS = Object.freeze({
  files_prepare_upload:
    "Reserve an authorized file upload for one domain operation. Hash the source with canonical unpadded base64url SHA-256, then run nebartva-http upload --metadata transfer.json --file source. The provider effect needs a separate consuming tool; file bytes never travel in MCP.",
  files_transfer_status:
    "Read the current state of a transfer owned by this verified agent session. Returns metadata only; bytes move with nebartva-http.",
  files_release_transfer:
    "Release owned file staging. Never deletes provider content, and works for owned downloads through read-only access.",
});
const LIFECYCLE_SCHEMA = Object.freeze({
  type: "object",
  properties: {
    transfer_id: {
      type: "string",
      pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    },
  },
  required: ["transfer_id"],
  additionalProperties: false,
});
/** The published files_prepare_upload input schema. */
export function uploadInputSchema<Request>(store: TransferStore<Request>): Record<string, unknown> {
  const operations = store.options.operations
    .filter((operation) => operation.upload)
    .map((operation) => operation.id)
    .sort();
  const schemas = new Map(store.options.operations.map((operation) => [operation.id, operation.contextSchema]));
  return {
    type: "object",
    properties: {
      operation: { type: "string", enum: operations },
      context: { type: "object" },
      filename: { type: "string", minLength: 1, maxLength: 255 },
      mime_type: { type: "string" },
      size_bytes: { type: "integer", minimum: 0, maximum: store.limits.maxFileBytes },
      sha256: { type: "string", minLength: 43, maxLength: 43, pattern: "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$" },
    },
    required: ["operation", "context", "filename", "mime_type", "size_bytes", "sha256"],
    additionalProperties: false,
    allOf: operations.map((operation) => ({
      if: { properties: { operation: { const: operation } }, required: ["operation"] },
      then: { properties: { context: schemas.get(operation) } },
    })),
  };
}
/**
 * A zod schema that publishes exactly `schema` and accepts any object, so the
 * library validates arguments itself and answers with the contract envelope.
 */
function published(schema: Record<string, unknown>) {
  return z.looseObject({}).meta(JSON.parse(JSON.stringify(schema)));
}
function annotations(readOnly: boolean, idempotent: boolean) {
  return { readOnlyHint: readOnly, destructiveHint: false, idempotentHint: idempotent, openWorldHint: false };
}
/** SDK initialization-era adapter; capabilities() also supplies modern discovery registries. */
export function registerMCP<Request>(
  server: McpServer,
  store: TransferStore<Request>,
  options: McpAdapterOptions<Request>,
): void {
  const settings = capabilities(store);
  server.server.registerCapabilities({
    extensions: { [EXTENSION_ID]: settings },
  });
  async function call(action: () => Promise<unknown>) {
    try {
      return result(await action());
    } catch (error) {
      const failure = commonFailure(error);
      return { ...result(failure.envelope()), isError: true };
    }
  }
  if (settings.upload) {
    server.registerTool(
      "files_prepare_upload",
      {
        description: TOOL_DESCRIPTIONS.files_prepare_upload,
        inputSchema: published(uploadInputSchema(store)),
        _meta: { [EXTENSION_ID]: { kind: "prepare-upload" } },
        annotations: annotations(false, false),
      },
      async (input, extra) =>
        call(() =>
          store.prepareUpload(
            options.request(extra),
            input as unknown as import("./index.ts").PrepareUploadInput,
          ),
        ),
    );
  }
  server.registerTool(
    "files_transfer_status",
    {
      description: TOOL_DESCRIPTIONS.files_transfer_status,
      inputSchema: published(LIFECYCLE_SCHEMA),
      _meta: { [EXTENSION_ID]: { kind: "status" } },
      annotations: annotations(true, true),
    },
    async (input, extra) =>
      call(() => store.status(options.request(extra), validateLifecycleInput(input).transfer_id)),
  );
  server.registerTool(
    "files_release_transfer",
    {
      description: TOOL_DESCRIPTIONS.files_release_transfer,
      inputSchema: published(LIFECYCLE_SCHEMA),
      _meta: { [EXTENSION_ID]: { kind: "release" } },
      annotations: annotations(false, true),
    },
    async (input, extra) =>
      call(() => store.release(options.request(extra), validateLifecycleInput(input).transfer_id)),
  );
  server.registerResource(
    "file_transfers_usage",
    USAGE_URI,
    {
      mimeType: "text/markdown",
      description: "Common attested upload/download commands and lifecycle",
    },
    // The host's MCP authentication protects resources/read like any other
    // resource; the library adds no check.
    async (uri) => {
      return {
        contents: [
          { uri: uri.href, mimeType: "text/markdown", text: USAGE_MARKDOWN },
        ],
      };
    },
  );
}
export function register<Request, AppEnv extends Env = Env>(options: {
  app: Hono<AppEnv>;
  server: McpServer;
  store: TransferStore<Request>;
  http: HonoAdapterOptions<Request>;
  mcp: McpAdapterOptions<Request>;
}): void {
  registerHono(options.app, options.store, options.http);
  registerMCP(options.server, options.store, options.mcp);
}
