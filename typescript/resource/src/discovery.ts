import { isObject, parseStrictJson } from "./json.ts";
import type { DiscoveryOptions, JsonObject, JsonValue } from "./types.ts";

export const DEFAULT_MCP_PATHS: readonly string[] = Object.freeze(["/mcp", "/mcp/"]);
/** Protocol setup and tool schemas only; never data, effects, or batches. */
export const BASE_DISCOVERY_METHODS: readonly string[] = Object.freeze([
  "initialize",
  "server/discover",
  "tools/list",
  "skills/list",
  "ping",
  "notifications/initialized",
]);
const RPC_KEYS = new Set(["jsonrpc", "id", "method", "params"]);

/** One parsed JSON-RPC 2.0 request or notification. */
export interface JsonRpcCall {
  id?: JsonValue;
  method: string;
  params?: JsonObject;
}

/**
 * Parse a body as exactly one JSON-RPC 2.0 object: valid UTF-8, no duplicate
 * member at any depth, only `jsonrpc`, `id`, `method`, and `params`, with
 * `params` an object when present. Returns undefined for anything else,
 * including batches.
 */
export function parseJsonRpc(body: Uint8Array | undefined): JsonRpcCall | undefined {
  if (!body || body.length === 0) return undefined;
  let rpc: JsonValue;
  try {
    rpc = parseStrictJson(body);
  } catch {
    return undefined;
  }
  if (
    !isObject(rpc) ||
    rpc.jsonrpc !== "2.0" ||
    typeof rpc.method !== "string" ||
    !Object.keys(rpc).every((key) => RPC_KEYS.has(key)) ||
    (Object.hasOwn(rpc, "params") && !isObject(rpc.params))
  ) {
    return undefined;
  }
  const call: JsonRpcCall = { method: rpc.method };
  if (Object.hasOwn(rpc, "id")) call.id = rpc.id as JsonValue;
  if (Object.hasOwn(rpc, "params")) call.params = rpc.params as JsonObject;
  return call;
}

/** Whether a parsed call is a grant-free discovery method. */
export function isDiscoveryCall(call: JsonRpcCall | undefined, options: DiscoveryOptions = {}): boolean {
  if (!call) return false;
  if (BASE_DISCOVERY_METHODS.includes(call.method) || (options.extraMethods ?? []).includes(call.method)) return true;
  const uri = call.params?.uri;
  return call.method === "resources/read" && typeof uri === "string" && uri.startsWith("skill://");
}

/**
 * Classify a request as grant-free MCP discovery (`/v1/request-authenticate`)
 * or not (`/v1/request-authorize`). Pure.
 */
export function isDiscovery(
  method: string,
  path: string,
  body: Uint8Array | undefined,
  options: DiscoveryOptions = {},
): boolean {
  if (!(options.paths ?? DEFAULT_MCP_PATHS).includes(path)) return false;
  if (method === "GET") return options.getIsDiscovery === true && (!body || body.length === 0);
  if (method !== "POST") return false;
  return isDiscoveryCall(parseJsonRpc(body), options);
}
