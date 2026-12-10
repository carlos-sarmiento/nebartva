/**
 * node:http adapter: helpers that verify an `IncomingMessage`, send errors,
 * and serve the grant callbacks. Uses the exact `rawHeaders` and the raw
 * request target (`req.url`).
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { bodyLimitOf, routeOptions } from "./adapter.ts";
import type { AdapterOptions } from "./adapter.ts";
import type { Authorizer } from "./authorizer.ts";
import { readBody } from "./body.ts";
import { REVOCATIONS_PATH, revocationHandler, VALIDATE_PATH, validationHandler } from "./callbacks.ts";
import type { CallbackHandler, CallbackResponse, RevocationNotice, ValidationPolicy } from "./callbacks.ts";
import type { ResourceConfig } from "./config.ts";
import type { JsonRpcCall } from "./discovery.ts";
import { ResourceError } from "./errors.ts";
import { normalizeTarget } from "./observe.ts";
import { asResourceError, renderJsonError } from "./render.ts";
import type { ErrorRenderer, RenderContext } from "./render.ts";
import type { RequestFacts, Verified } from "./types.ts";
import { verifiedChunks } from "./verify-body.ts";

/** Request facts for a node:http request, with buffered bytes or a precomputed digest. */
export function nodeFacts(req: IncomingMessage, body: { body?: Uint8Array; bodySha256?: string } = {}): RequestFacts {
  const facts: RequestFacts = { method: req.method ?? "GET", target: req.url ?? "/", headers: req.rawHeaders };
  if (body.body !== undefined) facts.body = body.body;
  if (body.bodySha256 !== undefined) facts.bodySha256 = body.bodySha256;
  return facts;
}

/**
 * Buffer a node:http request body up to `limit` bytes. Above it: 413
 * `request_too_large`; a disconnect or incomplete body: 400 `request_incomplete`.
 */
export async function readNodeBody(req: IncomingMessage, limit: number): Promise<Uint8Array> {
  const declared = req.headers["content-length"];
  if (declared !== undefined && /^[0-9]+$/.test(declared) && Number(declared) > limit) {
    throw new ResourceError("request_too_large", "request body too large");
  }
  const body = await readBody(req, limit);
  if (!req.complete) throw new ResourceError("request_incomplete", "request body could not be read");
  return body;
}

export interface NodeAdapterOptions extends AdapterOptions {
  /**
   * Streaming routes: a precomputed digest from data the service trusts
   * (never from the attestation). The body is not buffered; read it from the
   * returned `stream`, which verifies the bytes and errors with
   * `body_digest_mismatch` before the final chunk on a mismatch.
   */
  precomputedDigest?: (req: IncomingMessage) => string | undefined | Promise<string | undefined>;
  /** Limit for a verified streaming body; unlimited by default. */
  streamLimit?: number;
}

export interface NodeVerification {
  verified: Verified;
  facts: RequestFacts;
  /** The buffered body; undefined on a streaming route. */
  body: Uint8Array | undefined;
  /** The body as one JSON-RPC call, for passing on without a second parse. */
  call: JsonRpcCall | undefined;
  /** The verified body stream on a streaming route. */
  stream: AsyncGenerator<Uint8Array, void, undefined> | undefined;
}

/** Thrown by `verifyNodeRequest`: the `ResourceError` plus the render context. */
export class NodeVerificationError extends Error {
  readonly error: ResourceError;
  readonly context: RenderContext;
  constructor(error: ResourceError, context: RenderContext) {
    super(error.message);
    this.name = "NodeVerificationError";
    this.error = error;
    this.context = context;
  }
}

/**
 * Verify one request: reject other credentials if configured, buffer the body
 * (or take the precomputed digest), resolve the route's options, and call
 * the authority. Throws `NodeVerificationError`.
 */
export async function verifyNodeRequest(
  authorizer: Authorizer,
  req: IncomingMessage,
  options: NodeAdapterOptions = {},
): Promise<NodeVerification> {
  let facts: RequestFacts | undefined;
  let call: JsonRpcCall | undefined;
  try {
    const precomputed = options.precomputedDigest ? await options.precomputedDigest(req) : undefined;
    const body = precomputed === undefined ? await readNodeBody(req, bodyLimitOf(options)) : undefined;
    facts = nodeFacts(req, precomputed === undefined ? { body: body! } : { bodySha256: precomputed });
    const route = await routeOptions(facts, options);
    call = route.call;
    const verified = await authorizer.verify(facts, route.verify);
    const stream =
      precomputed === undefined
        ? undefined
        : verifiedChunks(req, precomputed, options.streamLimit === undefined ? {} : { limit: options.streamLimit });
    return { verified, facts, body, call, stream };
  } catch (error) {
    throw new NodeVerificationError(asResourceError(error), { ...(call ? { call } : {}), ...(facts ? { facts } : {}) });
  }
}

/** Send a rendered error, unless headers were already sent. */
export function sendError(
  res: ServerResponse,
  error: unknown,
  renderer: ErrorRenderer = renderJsonError,
  context: RenderContext = {},
): void {
  const failure = error instanceof NodeVerificationError ? error : undefined;
  const rendered = renderer(failure ? failure.error : asResourceError(error), failure ? failure.context : context);
  if (res.headersSent) {
    res.destroy();
    return;
  }
  res.writeHead(rendered.status, rendered.headers);
  res.end(rendered.body);
}

function sendCallback(res: ServerResponse, response: CallbackResponse): void {
  res.writeHead(response.status, response.headers);
  res.end(response.body);
}

/** Run a framework-neutral callback handler for a node:http request. */
export async function runNodeCallback(handler: CallbackHandler, req: IncomingMessage, res: ServerResponse): Promise<void> {
  sendCallback(res, await handler({ method: req.method ?? "GET", headers: req.rawHeaders, body: req }));
}

export interface NodeCallbackOptions {
  /** The validation policy; omit to not serve the validation route. */
  validation?: ValidationPolicy;
  /** Serve the revocation route (default true). */
  revocation?: boolean;
  onRevocation?: (notice: RevocationNotice) => void | Promise<void>;
}

/**
 * A request handler for the grant callbacks. It answers and resolves true
 * for `/.well-known/nebartva/validate` and `/.well-known/nebartva/revocations`,
 * and resolves false (without touching the response) for any other path.
 */
export function nodeCallbacks(
  config: ResourceConfig,
  options: NodeCallbackOptions,
): (req: IncomingMessage, res: ServerResponse) => Promise<boolean> {
  const validate = options.validation ? validationHandler(config, options.validation) : undefined;
  const revoke = options.revocation === false ? undefined : revocationHandler(config, options.onRevocation);
  return async (req, res) => {
    const path = normalizeTarget(req.url ?? "/").split("?", 1)[0];
    const handler = path === VALIDATE_PATH ? validate : path === REVOCATIONS_PATH ? revoke : undefined;
    if (!handler) return false;
    await runNodeCallback(handler, req, res);
    return true;
  };
}

/**
 * Wrap a node:http handler: verify the request, then call the handler with
 * the verification; denials are sent with the renderer.
 */
export function withNebartva(
  authorizer: Authorizer,
  handler: (req: IncomingMessage, res: ServerResponse, verification: NodeVerification) => void | Promise<void>,
  options: NodeAdapterOptions = {},
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  return async (req, res) => {
    let verification: NodeVerification;
    try {
      verification = await verifyNodeRequest(authorizer, req, options);
    } catch (error) {
      sendError(res, error, options.renderError);
      return;
    }
    await handler(req, res, verification);
  };
}
