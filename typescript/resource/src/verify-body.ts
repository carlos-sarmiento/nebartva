import { createHash } from "node:crypto";
import { ResourceError } from "./errors.ts";
import { isDigest } from "./observe.ts";

export interface DigestVerifierOptions {
  /** Largest accepted body; above it the stream errors with `request_too_large`. */
  limit?: number;
}

/**
 * Check streamed bytes against a precomputed digest. Every chunk is hashed as
 * it passes, and the final chunk is held back until the digest of everything
 * read matches: on a mismatch the consumer never receives the last bytes and
 * the stream errors with `body_digest_mismatch` instead of ending. Stage the
 * bytes and commit only after a clean end.
 */
export async function* verifiedChunks(
  source: AsyncIterable<Uint8Array> | ReadableStream<Uint8Array>,
  expected: string,
  options: DigestVerifierOptions = {},
): AsyncGenerator<Uint8Array, void, undefined> {
  if (!isDigest(expected)) throw new TypeError("expected digest is not a canonical unpadded base64url SHA-256");
  const hash = createHash("sha256");
  const limit = options.limit ?? Number.POSITIVE_INFINITY;
  let size = 0;
  let held: Uint8Array | undefined;
  const iterable: AsyncIterable<Uint8Array> =
    typeof (source as ReadableStream<Uint8Array>).getReader === "function"
      ? streamIterable(source as ReadableStream<Uint8Array>)
      : (source as AsyncIterable<Uint8Array>);
  try {
    for await (const chunk of iterable) {
      if (chunk.length === 0) continue;
      size += chunk.length;
      if (size > limit) throw new ResourceError("request_too_large", "request body too large");
      hash.update(chunk);
      if (held) yield held;
      held = chunk;
    }
  } catch (error) {
    if (error instanceof ResourceError) throw error;
    throw new ResourceError("request_incomplete", "request body could not be read");
  }
  if (hash.digest("base64url") !== expected) {
    throw new ResourceError("body_digest_mismatch", "request body differs from the authorized digest");
  }
  if (held) yield held;
}

async function* streamIterable(stream: ReadableStream<Uint8Array>): AsyncGenerator<Uint8Array> {
  const reader = stream.getReader();
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) return;
      yield next.value;
    }
  } finally {
    reader.cancel().catch(() => {});
  }
}

/** `verifiedChunks` as a `ReadableStream`, for replacing a Fetch request body. */
export function verifiedStream(
  source: AsyncIterable<Uint8Array> | ReadableStream<Uint8Array>,
  expected: string,
  options: DigestVerifierOptions = {},
): ReadableStream<Uint8Array> {
  const iterator = verifiedChunks(source, expected, options);
  return new ReadableStream<Uint8Array>({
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
      await iterator.return(undefined);
    },
  });
}
