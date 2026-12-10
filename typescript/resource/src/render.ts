import type { JsonRpcCall } from "./discovery.ts";
import { ResourceError } from "./errors.ts";
import type { RequestFacts } from "./types.ts";

/** An error answer for an adapter to send. */
export interface RenderedError {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface RenderContext {
  /** The parsed JSON-RPC call, when the body was one. */
  call?: JsonRpcCall;
  facts?: RequestFacts;
}

/** Turns a `ResourceError` into an HTTP answer; the denial renderer hook. */
export type ErrorRenderer = (error: ResourceError, context: RenderContext) => RenderedError;

/** Map anything thrown to a `ResourceError`: a usage error (anything else) is 500 `internal_error`. */
export function asResourceError(error: unknown): ResourceError {
  return error instanceof ResourceError ? error : new ResourceError("internal_error", "request authorization failed");
}

/** The default renderer: `{"error": category}`, plus the grant hint on a 403. */
export const renderJsonError: ErrorRenderer = (error) => ({
  status: error.status ?? 500,
  headers: { "content-type": "application/json", "cache-control": "no-store" },
  body: JSON.stringify(error.toJSON()),
});

export interface JsonRpcRendererOptions {
  /** The JSON-RPC error code; default -32001. */
  code?: number;
  /** An HTTP status that replaces the error's own (for example 200); default the error's status. */
  httpStatus?: number;
}

/**
 * Render denials of MCP requests as JSON-RPC errors carrying the default
 * error body as `data`; requests that were not a JSON-RPC call keep the
 * default JSON body.
 */
export function jsonRpcErrorRenderer(options: JsonRpcRendererOptions = {}): ErrorRenderer {
  return (error, context) => {
    // A notification (no id) gets the plain JSON body.
    if (!context.call || !Object.hasOwn(context.call, "id")) return renderJsonError(error, context);
    const status = options.httpStatus ?? error.status ?? 500;
    return {
      status,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: context.call.id ?? null,
        error: { code: options.code ?? -32001, message: error.category, data: error.toJSON() },
      }),
    };
  };
}
