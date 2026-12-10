import { checkBodyLimit, DEFAULT_BODY_LIMIT } from "./body.ts";
import { parseJsonRpc } from "./discovery.ts";
import type { JsonRpcCall } from "./discovery.ts";
import { routingPath } from "./observe.ts";
import type { ErrorRenderer } from "./render.ts";
import type { RequestFacts, VerifyOptions } from "./types.ts";


/** What a route resolver sees: the facts and the already parsed JSON-RPC call. */
export interface ResolveInput {
  facts: RequestFacts;
  /** The body as one JSON-RPC call, or undefined (batch, not JSON, precomputed digest). */
  call: JsonRpcCall | undefined;
  /** The decoded routing path. */
  path: string;
}

/** Options shared by the Hono and node:http adapters. */
export interface AdapterOptions {
  /** Buffered body limit; default 2 MiB, at most 16 MiB. Above it: 413. */
  bodyLimit?: number;
  /** Static verification options for the route. */
  verify?: VerifyOptions;
  /**
   * Per-request options (capability from tool arguments, policy, forced
   * mode), merged over `verify`. Receives the parsed JSON-RPC call so
   * per-tool capabilities need no second body parse.
   */
  resolve?: (input: ResolveInput) => VerifyOptions | undefined | Promise<VerifyOptions | undefined>;
  /** Refuse `Authorization`, `Cookie`, or `Agent-Session` alongside the attestation (401). */
  rejectOtherCredentials?: boolean;
  /**
   * The prefix the routed app is mounted under, for example `/ops` when it
   * serves `/ops/mcp` while its own routes are written as `/mcp`. MCP-ness and
   * discovery then classify on the stripped path, as the mounted app sees it,
   * while the attestation still binds the received target. Deployment
   * configuration: never take it from a client header such as
   * `X-Forwarded-Prefix`.
   */
  mountPrefix?: string;
  /** The denial renderer hook; default JSON bodies. */
  renderError?: ErrorRenderer;
}

export function bodyLimitOf(options: AdapterOptions): number {
  return checkBodyLimit(options.bodyLimit ?? DEFAULT_BODY_LIMIT);
}

/** Parse the call (buffered bodies only) and merge the route's options. */
export async function routeOptions(
  facts: RequestFacts,
  options: AdapterOptions,
): Promise<{ call: JsonRpcCall | undefined; verify: VerifyOptions }> {
  if (options.mountPrefix !== undefined && facts.mountPrefix === undefined) facts.mountPrefix = options.mountPrefix;
  const call = facts.bodySha256 === undefined ? parseJsonRpc(facts.body) : undefined;
  const resolved = options.resolve ? await options.resolve({ facts, call, path: routingPath(facts) }) : undefined;
  const verify: VerifyOptions = { ...options.verify, ...resolved };
  if (options.rejectOtherCredentials) verify.rejectOtherCredentials = true;
  return { call, verify };
}
