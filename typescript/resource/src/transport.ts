import { request as httpsRequest } from "node:https";
import { TRUST_ROOTS_PEM } from "./trust-roots.ts";

/** One outgoing authority request. */
export interface TransportRequest {
  method: "GET" | "POST";
  url: string;
  headers: Record<string, string>;
  body?: string;
  /** Aborts at the total deadline. */
  signal: AbortSignal;
}

/** The authority's answer: status and body bytes or stream. */
export interface TransportResponse {
  status: number;
  body: ReadableStream<Uint8Array> | AsyncIterable<Uint8Array> | Uint8Array | string | null;
}

/**
 * Sends one request to the authority. Implementations must not follow
 * redirects and must verify TLS. Injectable for tests.
 */
export type Transport = (request: TransportRequest) => Promise<TransportResponse>;

/** The pinned root certificates, one PEM block each (the bundle's labels dropped). */
const PINNED_ROOTS: readonly string[] = Object.freeze(
  TRUST_ROOTS_PEM.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----/g) ?? [],
);

/**
 * The default authority transport: `node:https` trusting exactly the pinned
 * Mozilla roots (`TRUST_ROOTS_PEM`), never Node's or the platform's own
 * store, plus `caPem` (the `ca_file` bundle) when given. HTTPS only, TLS
 * verified, redirects returned (and refused by the authorizer), the body
 * streamed so the authorizer's size limit applies.
 */
export function trustTransport(caPem?: string): Transport {
  const ca = caPem === undefined ? [...PINNED_ROOTS] : [...PINNED_ROOTS, caPem];
  return (request) =>
    new Promise<TransportResponse>((resolve, reject) => {
      const url = new URL(request.url);
      if (url.protocol !== "https:") {
        reject(new Error("the authority transport is HTTPS only"));
        return;
      }
      const headers: Record<string, string> = { ...request.headers };
      if (request.body !== undefined) headers["content-length"] = String(Buffer.byteLength(request.body));
      const outgoing = httpsRequest(url, { method: request.method, headers, ca, signal: request.signal }, (response) => {
        resolve({ status: response.statusCode ?? 0, body: response });
      });
      outgoing.on("error", reject);
      outgoing.end(request.body);
    });
}

/** Read a transport body completely, failing above `limit` bytes. */
export async function readLimited(body: TransportResponse["body"], limit: number, signal?: AbortSignal): Promise<Uint8Array> {
  if (body === null) return new Uint8Array(0);
  if (typeof body === "string") body = new TextEncoder().encode(body);
  if (body instanceof Uint8Array) {
    if (body.length > limit) throw new RangeError("body over limit");
    return body;
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  const iterate = async (iterable: AsyncIterable<Uint8Array>): Promise<void> => {
    for await (const chunk of iterable) {
      signal?.throwIfAborted();
      size += chunk.length;
      if (size > limit) throw new RangeError("body over limit");
      chunks.push(chunk);
    }
  };
  if (typeof (body as ReadableStream<Uint8Array>).getReader === "function") {
    const reader = (body as ReadableStream<Uint8Array>).getReader();
    try {
      for (;;) {
        signal?.throwIfAborted();
        const next = await reader.read();
        if (next.done) break;
        size += next.value.length;
        if (size > limit) throw new RangeError("body over limit");
        chunks.push(next.value);
      }
    } finally {
      reader.cancel().catch(() => {});
    }
  } else {
    await iterate(body as AsyncIterable<Uint8Array>);
  }
  const result = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }
  return result;
}
