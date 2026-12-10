import { ResourceError } from "./errors.ts";
import type { ErrorCategory } from "./errors.ts";

/** A request body in any shape adapters see. */
export type BodySource = Uint8Array | string | ReadableStream<Uint8Array> | AsyncIterable<Uint8Array> | null | undefined;

/** Default per-route buffering limit (2 MiB). */
export const DEFAULT_BODY_LIMIT = 2 * 1024 * 1024;
/** The authority's largest request body (16 MiB); no route buffers more. */
export const MAX_BODY_LIMIT = 16 * 1024 * 1024;

export function checkBodyLimit(limit: number): number {
  if (!Number.isSafeInteger(limit) || limit < 0 || limit > MAX_BODY_LIMIT) {
    throw new TypeError(`body limit must be an integer from 0 to ${MAX_BODY_LIMIT}`);
  }
  return limit;
}

function concat(chunks: Uint8Array[], size: number): Uint8Array {
  if (chunks.length === 1) return chunks[0]!;
  const result = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }
  return result;
}

/**
 * Buffer a body up to `limit` bytes. Above it: `tooLarge` (413). A read
 * failure or disconnect: `request_incomplete` (400).
 */
export async function readBody(
  source: BodySource,
  limit: number,
  tooLarge: ErrorCategory = "request_too_large",
): Promise<Uint8Array> {
  if (source === null || source === undefined) return new Uint8Array(0);
  if (typeof source === "string") source = new TextEncoder().encode(source);
  if (source instanceof Uint8Array) {
    if (source.length > limit) throw new ResourceError(tooLarge, "request body too large");
    return source;
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  const add = (chunk: Uint8Array | string): void => {
    const bytes = typeof chunk === "string" ? new TextEncoder().encode(chunk) : chunk;
    size += bytes.length;
    if (size > limit) throw new ResourceError(tooLarge, "request body too large");
    chunks.push(bytes);
  };
  try {
    if (typeof (source as ReadableStream<Uint8Array>).getReader === "function") {
      const reader = (source as ReadableStream<Uint8Array>).getReader();
      try {
        for (;;) {
          const next = await reader.read();
          if (next.done) break;
          add(next.value);
        }
      } finally {
        reader.cancel().catch(() => {});
      }
    } else {
      for await (const chunk of source as AsyncIterable<Uint8Array>) add(chunk);
    }
  } catch (error) {
    if (error instanceof ResourceError) throw error;
    throw new ResourceError("request_incomplete", "request body could not be read");
  }
  return concat(chunks, size);
}
