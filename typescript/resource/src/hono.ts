/**
 * Hono adapter: middleware that verifies each agent request and exposes the
 * verified principal through the Hono context, and the grant callback routes.
 * Works on Node.js (`@hono/node-server`, which preserves raw headers and the
 * raw request target) and on Bun.
 */
import type { Context, Env, Hono, MiddlewareHandler } from "hono";
import { bodyLimitOf, routeOptions } from "./adapter.ts";
import type { AdapterOptions } from "./adapter.ts";
import type { Authorizer } from "./authorizer.ts";
import { readBody } from "./body.ts";
import { REVOCATIONS_PATH, revocationHandler, VALIDATE_PATH, validationHandler } from "./callbacks.ts";
import type { CallbackHandler, CallbackResponse, RevocationNotice, ValidationPolicy } from "./callbacks.ts";
import type { ResourceConfig } from "./config.ts";
import type { JsonRpcCall } from "./discovery.ts";
import { ResourceError } from "./errors.ts";
import { EMPTY_SHA256 } from "./observe.ts";
import { asResourceError, renderJsonError } from "./render.ts";
import type { HeaderInput, RequestFacts, Verified } from "./types.ts";
import { verifiedStream } from "./verify-body.ts";

/** The default context variable holding `Verified`. */
export const VERIFIED_KEY = "nebartva";

/** Declare `Variables: NebartvaVariables` in your Hono `Env` to type `c.get("nebartva")`. */
export interface NebartvaVariables {
  nebartva: Verified;
}

interface NodeBindings {
  incoming?: { url?: string; rawHeaders?: string[] };
}

function incoming(c: Context): NodeBindings["incoming"] {
  const env = c.env as NodeBindings | undefined;
  return env && typeof env === "object" ? env.incoming : undefined;
}

/** Raw request headers: Node's exact `rawHeaders` when present, else the Fetch `Headers`. */
export function honoHeaders(c: Context): HeaderInput {
  return incoming(c)?.rawHeaders ?? c.req.raw.headers;
}

/** The raw request target: Node's `req.url` when present, else the URL's path and query. */
export function honoTarget(c: Context): string {
  const raw = incoming(c)?.url;
  if (typeof raw === "string" && raw !== "") return raw;
  const url = new URL(c.req.url);
  return url.pathname + url.search;
}

/** Request facts for a Hono request, with buffered bytes or a precomputed digest. */
export function honoFacts(c: Context, body: { body?: Uint8Array; bodySha256?: string } = {}): RequestFacts {
  const facts: RequestFacts = { method: c.req.method, target: honoTarget(c), headers: honoHeaders(c) };
  if (body.body !== undefined) facts.body = body.body;
  if (body.bodySha256 !== undefined) facts.bodySha256 = body.bodySha256;
  return facts;
}

/**
 * Buffer the request body up to `limit` bytes (413 above it) and replay it to
 * the application by replacing `c.req.raw`, as Hono's own body-limit
 * middleware does, so later `c.req.json()` and `c.req.raw` both see the bytes.
 */
export async function bufferHonoBody(c: Context, limit: number): Promise<Uint8Array> {
  const raw = c.req.raw;
  if (raw.bodyUsed) {
    const bytes = new Uint8Array(await c.req.arrayBuffer());
    if (bytes.length > limit) throw new ResourceError("request_too_large", "request body too large");
    return bytes;
  }
  const declared = raw.headers.get("content-length");
  if (declared !== null && /^[0-9]+$/.test(declared) && Number(declared) > limit) {
    throw new ResourceError("request_too_large", "request body too large");
  }
  if (raw.body === null) return new Uint8Array(0);
  const bytes = await readBody(raw.body, limit);
  c.req.raw = new Request(raw, { body: bytes as BodyInit });
  return bytes;
}

/**
 * Replace the request body with one that checks the bytes against a
 * precomputed digest as the application reads them (see `verifiedChunks`).
 */
export function verifyHonoBody(c: Context, expected: string, limit?: number): void {
  const raw = c.req.raw;
  if (raw.body === null) {
    if (expected !== EMPTY_SHA256) throw new ResourceError("body_digest_mismatch", "request body differs from the authorized digest");
    return;
  }
  const stream = verifiedStream(raw.body, expected, limit === undefined ? {} : { limit });
  c.req.raw = new Request(raw, { body: stream, duplex: "half" } as RequestInit);
}

export interface HonoAdapterOptions extends AdapterOptions {
  /**
   * Streaming routes: return a precomputed body digest taken from data the
   * service trusts (for example its own upload reservation), never from the
   * attestation. The body is then not buffered; the request is authorized
   * with that digest and `c.req.raw` is replaced by a stream that verifies
   * the bytes as the application reads them (`body_digest_mismatch`). Return
   * undefined to buffer this request normally.
   */
  precomputedDigest?: (c: Context) => string | undefined | Promise<string | undefined>;
  /** Limit for a verified streaming body; unlimited by default. */
  streamLimit?: number;
  /** Context variable for `Verified`; default `nebartva`. */
  key?: string;
}

/**
 * Middleware: verify the request (buffering and replaying the body), set
 * `Verified` in the context, then run the route. Denials are rendered by
 * `renderError`.
 */
export function nebartva<E extends Env = Env>(authorizer: Authorizer, options: HonoAdapterOptions = {}): MiddlewareHandler<E> {
  const limit = bodyLimitOf(options);
  const render = options.renderError ?? renderJsonError;
  const key = options.key ?? VERIFIED_KEY;
  return async (c, next) => {
    let facts: RequestFacts | undefined;
    let call: JsonRpcCall | undefined;
    try {
      const precomputed = options.precomputedDigest ? await options.precomputedDigest(c) : undefined;
      if (precomputed !== undefined) {
        facts = honoFacts(c, { bodySha256: precomputed });
      } else {
        facts = honoFacts(c, { body: await bufferHonoBody(c, limit) });
      }
      const route = await routeOptions(facts, options);
      call = route.call;
      const verified = await authorizer.verify(facts, route.verify);
      if (precomputed !== undefined) verifyHonoBody(c, precomputed, options.streamLimit);
      c.set(key as never, verified as never);
    } catch (error) {
      const rendered = render(asResourceError(error), { ...(call ? { call } : {}), ...(facts ? { facts } : {}) });
      return new Response(rendered.body, { status: rendered.status, headers: rendered.headers });
    }
    await next();
  };
}

/** The `Verified` the middleware stored. Throws when the middleware did not run. */
export function getVerified(c: Context, key = VERIFIED_KEY): Verified {
  const verified = c.get(key as never) as Verified | undefined;
  if (!verified) throw new Error("Nebartva middleware did not verify this request");
  return verified;
}

function send(response: CallbackResponse): Response {
  return new Response(response.body ?? null, { status: response.status, headers: response.headers });
}

/** Run a framework-neutral callback handler for a Hono request. */
export async function runHonoCallback(handler: CallbackHandler, c: Context): Promise<Response> {
  return send(await handler({ method: c.req.method, headers: honoHeaders(c), body: c.req.raw.body }));
}

export interface HonoCallbackOptions {
  /** The validation policy; omit to not mount the validation route. */
  validation?: ValidationPolicy;
  /** Mount the revocation route (default true). */
  revocation?: boolean;
  onRevocation?: (notice: RevocationNotice) => void | Promise<void>;
}

/**
 * Mount `POST /.well-known/nebartva/validate` and
 * `POST /.well-known/nebartva/revocations` on the app. Other methods answer 405.
 */
export function nebartvaCallbacks<E extends Env>(app: Hono<E>, config: ResourceConfig, options: HonoCallbackOptions): void {
  if (options.validation) {
    const handler = validationHandler(config, options.validation);
    app.all(VALIDATE_PATH, (c) => runHonoCallback(handler, c));
  }
  if (options.revocation !== false) {
    const handler = revocationHandler(config, options.onRevocation);
    app.all(REVOCATIONS_PATH, (c) => runHonoCallback(handler, c));
  }
}

