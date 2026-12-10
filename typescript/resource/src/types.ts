/** A JSON value as decoded by the package's strict parser. */
export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
export type JsonObject = { [key: string]: JsonValue };

/** A grant scope. */
export type Scope = "session" | "agent";

/**
 * Request headers in any of the shapes adapters see. Ordered `[name, value]`
 * pairs (or Node's flat `rawHeaders`) preserve repeated headers exactly. A
 * record may carry arrays for repeated values. A Fetch `Headers` object joins
 * repeated values with `", "`; a joined attestation is still rejected, but a
 * repeated `content-type` cannot be told apart from one value with a comma.
 */
export type HeaderInput =
  | ReadonlyArray<readonly [string, string]>
  | readonly string[]
  | Readonly<Record<string, string | readonly string[] | undefined>>
  | Headers;

/** The framework-neutral facts of one received request. */
export interface RequestFacts {
  method: string;
  /** The request target exactly as received: raw path, then `?` and the raw query. */
  target: string;
  /** The decoded path, including the mount prefix when there is one, derived from
   * `target` when absent. MCP-ness and discovery classify on the routing path,
   * this path with `mountPrefix` removed (see `stripMountPrefix`).
   */
  path?: string;
  /**
   * The prefix the application is mounted under, as its own router sees it.
   * Deployment configuration supplied by the adapter or the service, never
   * read from a client header such as `X-Forwarded-Prefix`.
   */
  mountPrefix?: string;
  headers: HeaderInput;
  /** The exact body bytes. Absent with `bodySha256`, or for an empty body. */
  body?: Uint8Array;
  /**
   * A precomputed unpadded base64url SHA-256 of the body, instead of `body`.
   * It must come from data the service trusts (never from decoding the
   * attestation), and the service must hash the bytes it then consumes and
   * abort before any effect on mismatch (see `digestVerifier`).
   */
  bodySha256?: string;
}

/** A capability to authorize. `scope` is always `session` on the wire. */
export interface Capability {
  type: string;
  payload: JsonValue;
  allowTargetSubset?: boolean;
  allowFieldSubset?: boolean;
}

/** The authority's verified principal. */
export interface Principal {
  agentId: string;
  runtimeId: string;
  sessionFingerprint: string;
  relayId?: string;
  /**
   * The raw session ID (the inbound session for a relayed attestation).
   * Present only with `includeSessionId`, which the service's registration
   * must permit.
   */
  sessionId?: string;
}

/** Coverage detail returned with `responseDetail: "coverage"`. */
export interface Coverage {
  coveredBy: Scope;
  standing: boolean;
  overridden: boolean;
}

/** An allow from `/v1/request-authorize`. */
export interface Authorization {
  kind: "authorization";
  /** Always the principal's agent ID. */
  agentId: string;
  principal: Principal;
  grantId: string;
  scope: Scope;
  /** Unix seconds, or null for standing access. */
  expiresAt: number | null;
  /** Present only with `includeRequestChannel` and when the authority returned one. */
  requestChannel?: string;
  /** Present only with `responseDetail: "coverage"` and when the authority returned it. */
  coverage?: Coverage;
  /** The capability that was authorized. */
  capability: Capability;
}

/** A successful `/v1/request-authenticate` (grant-free discovery). */
export interface Authentication {
  kind: "authentication";
  agentId: string;
  principal: Principal;
  /** Unix seconds. */
  expiresAt: number;
}

export type Verified = Authorization | Authentication;

/** Local refusals applied after an allow; each answers 403 `grant_required`. */
export interface DecisionPolicy {
  /** Refuse an allow covered by an agent-scoped grant. */
  requireSessionScope?: boolean;
  /** Refuse standing allows and allows whose remaining lifetime exceeds this. */
  maxRemainingTtlSeconds?: number;
  /** Refuse standing allows (`expires_at: null`). */
  refuseStanding?: boolean;
}

/** Grant-free MCP discovery classification options. */
export interface DiscoveryOptions {
  /** MCP paths; replaces the default `["/mcp", "/mcp/"]`. */
  paths?: readonly string[];
  /** Methods treated as discovery in addition to the base set. */
  extraMethods?: readonly string[];
  /** A `GET` with an empty body on an MCP path is discovery (an SSE stream). */
  getIsDiscovery?: boolean;
}

export interface VerifyOptions {
  /** Route-selected capability. Always authorized, even when the body looks like discovery. */
  capability?: Capability;
  policy?: DecisionPolicy;
  /** `auto` (default) classifies; `authenticate` forces identity only; `authorize` never takes discovery. */
  discovery?: "auto" | "authenticate" | "authorize";
  discoveryOptions?: DiscoveryOptions;
  includeRequestChannel?: boolean;
  responseDetail?: "coverage";
  /**
   * Ask for the raw session ID in the principal (`principal.sessionId`). The
   * authority honours it only when the service's registration sets
   * `expose_session_id`; otherwise the call fails with 500
   * `session_id_not_permitted`.
   */
  includeSessionId?: boolean;
  /**
   * Ask for the verified principal on a denial too. The authority honours it
   * only for a relay service whose registration sets
   * `expose_principal_on_denial` (else 500
   * `principal_on_denial_not_permitted`); the principal is then
   * `ResourceError.principal` on the 403.
   */
  includePrincipalOnDenial?: boolean;
  /** Replaces the `Nebartva-Request` header, for a request that carries one attestation per needed grant. */
  attestation?: string;
  /** Refuse `Authorization`, `Cookie`, or `Agent-Session` alongside the attestation (401 `headers_invalid`). */
  rejectOtherCredentials?: boolean;
}

/** The authority's ObservedRequest, as sent on the wire. */
export interface ObservedRequest {
  method: string;
  path_query: string;
  headers: Record<string, string>;
  body_sha256: string;
  idempotency_key?: string;
}

/** `GET /v1/grants/{grant_id}`. */
export interface GrantStatus {
  grantId: string;
  active: boolean;
  /** Unix seconds or null (standing). */
  expiresAt: number | null;
  /** Unix seconds or null. */
  revokedAt: number | null;
}
