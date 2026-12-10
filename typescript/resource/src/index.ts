/**
 * Nebartva resource-service package: online per-request authorization
 * against the authority and the grant callbacks. Framework-agnostic core;
 * adapters live in `@oripoto/nebartva-resource/hono` and
 * `@oripoto/nebartva-resource/node`, and a Zod schema in
 * `@oripoto/nebartva-resource/zod`.
 */
export { ResourceError, isResourceError } from "./errors.ts";
export type { ErrorCategory, ResourceErrorDetail } from "./errors.ts";
export type {
  Authentication,
  Authorization,
  Capability,
  Coverage,
  DecisionPolicy,
  DiscoveryOptions,
  GrantStatus,
  HeaderInput,
  JsonObject,
  JsonValue,
  ObservedRequest,
  Principal,
  RequestFacts,
  Scope,
  Verified,
  VerifyOptions,
} from "./types.ts";
export { parseDuration } from "./duration.ts";
export { loadConfig, checkCaPem, ResourceConfig, Secret, DEFAULT_TIMEOUT, MAX_TIMEOUT_MS, MAX_CA_FILE_BYTES } from "./config.ts";
export type { LoadConfigOptions } from "./config.ts";
export {
  AGENT_ID,
  RUNTIME_ID,
  SERVICE_ID,
  SERVICE_IDENTITY_PREFIX,
  isServiceIdentityId,
  parsePrincipal,
} from "./principal.ts";
export {
  ATTESTATION_HEADER,
  EMPTY_SHA256,
  MAX_ATTESTATION_BYTES,
  OTHER_CREDENTIALS,
  bodyDigest,
  headerValues,
  isDigest,
  normalizeTarget,
  observe,
  routingPath,
  stripMountPrefix,
  sha256,
  uniqueHeader,
} from "./observe.ts";
export {
  BASE_DISCOVERY_METHODS,
  DEFAULT_MCP_PATHS,
  isDiscovery,
  isDiscoveryCall,
  parseJsonRpc,
} from "./discovery.ts";
export type { JsonRpcCall } from "./discovery.ts";
export { parseStrictJson, jsonEqual } from "./json.ts";
export { AUTHENTICATION_VERSION, AUTHORIZATION_VERSION, Authorizer, MAX_ANSWER_BYTES } from "./authorizer.ts";
export type { AuthorizeOptions, AuthorizerOptions } from "./authorizer.ts";
export { trustTransport } from "./transport.ts";
export { TRUST_ROOTS_PEM, TRUST_ROOTS_VERSION } from "./trust-roots.ts";
export type { Transport, TransportRequest, TransportResponse } from "./transport.ts";
export { DEFAULT_BODY_LIMIT, MAX_BODY_LIMIT, readBody } from "./body.ts";
export type { BodySource } from "./body.ts";
export { verifiedChunks, verifiedStream } from "./verify-body.ts";
export type { DigestVerifierOptions } from "./verify-body.ts";
export { asResourceError, jsonRpcErrorRenderer, renderJsonError } from "./render.ts";
export type { ErrorRenderer, JsonRpcRendererOptions, RenderContext, RenderedError } from "./render.ts";

export type { AdapterOptions, ResolveInput } from "./adapter.ts";
export {
  MAX_APPROVAL_OPTIONS,
  MAX_REVOCATION_BODY,
  MAX_TTL_SECONDS,
  MAX_VALIDATION_BODY,
  REVOCATIONS_PATH,
  VALIDATE_PATH,
  ValidationRejection,
  accept,
  buildValidationAnswer,
  checkCallback,
  decodeValidationRequest,
  grantTablePolicy,
  optionKey,
  parseRevocation,
  reject,
  revocationHandler,
  standingAccessPolicy,
  validationHandler,
} from "./callbacks.ts";
export type {
  ApprovalOption,
  CallbackHandler,
  CallbackRequest,
  CallbackResponse,
  GrantOption,
  GrantPolicy,
  RejectionCode,
  RevocationNotice,
  ValidationAccept,
  ValidationPolicy,
  ValidationReject,
  ValidationRequest,
  ValidationResult,
} from "./callbacks.ts";
