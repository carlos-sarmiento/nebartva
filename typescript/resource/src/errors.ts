import type { Capability, Principal } from "./types.ts";

/** Error categories; status and category are the contract, messages are not. */
export type ErrorCategory =
  | "attestation_required"
  | "headers_invalid"
  | "identity_invalid"
  | "replay_detected"
  | "grant_required"
  | "authority_unavailable"
  | "request_too_large"
  | "request_incomplete"
  | "request_invalid"
  | "body_digest_mismatch"
  | "callback_unauthorized"
  | "method_not_allowed"
  | "revocation_invalid"
  | "revocation_too_large"
  | "revocation_unavailable"
  | "validation_response_invalid"
  | "validation_unavailable"
  | "grant_not_found"
  | "config_invalid"
  | "duration_invalid"
  | "principal_invalid"
  | "session_id_not_permitted"
  | "principal_on_denial_not_permitted"
  | "service_identity_http_only"
  | "internal_error";

const STATUS: Record<ErrorCategory, number | undefined> = {
  attestation_required: 401,
  headers_invalid: 401,
  identity_invalid: 401,
  replay_detected: 401,
  grant_required: 403,
  authority_unavailable: 503,
  request_too_large: 413,
  request_incomplete: 400,
  request_invalid: 400,
  body_digest_mismatch: 400,
  callback_unauthorized: 401,
  method_not_allowed: 405,
  revocation_invalid: 400,
  revocation_too_large: 413,
  revocation_unavailable: 503,
  validation_response_invalid: 500,
  validation_unavailable: 503,
  grant_not_found: 404,
  config_invalid: undefined,
  duration_invalid: undefined,
  principal_invalid: undefined,
  session_id_not_permitted: 500,
  principal_on_denial_not_permitted: 500,
  service_identity_http_only: 403,
  internal_error: 500,
};

export interface ResourceErrorDetail {
  /** The authority's denial reason, or the local decision policy that refused an allow. */
  reason?: string;
  /** The capability that was asked for, so an agent can request the exact grant. */
  capability?: Capability;
  /** The service ID that asked. */
  service?: string;
  /** The verified principal of a denial, with `includePrincipalOnDenial`. */
  principal?: Principal;
}

/**
 * Every failure of the package. Messages never contain tokens, attestations,
 * request bodies, or authority response bodies.
 */
export class ResourceError extends Error {
  readonly category: ErrorCategory;
  /** HTTP status, absent for startup errors such as `config_invalid`. */
  readonly status: number | undefined;
  readonly reason: string | undefined;
  readonly capability: Capability | undefined;
  readonly service: string | undefined;
  /** The verified principal of a denial, with `includePrincipalOnDenial`; never in `toJSON`. */
  readonly principal: Principal | undefined;

  constructor(category: ErrorCategory, message?: string, detail: ResourceErrorDetail = {}) {
    super(message ?? category);
    this.name = "ResourceError";
    this.category = category;
    this.status = STATUS[category];
    this.reason = detail.reason;
    this.capability = detail.capability;
    this.service = detail.service;
    this.principal = detail.principal;
  }

  /**
   * The default JSON error body: `{"error": category}`, and on a 403 the
   * non-secret `service`, `type`, `payload`, and `reason`.
   */
  toJSON(): Record<string, unknown> {
    const body: Record<string, unknown> = { error: this.category };
    if (this.status === 403) {
      if (this.service !== undefined) body.service = this.service;
      if (this.capability !== undefined) {
        body.type = this.capability.type;
        body.payload = this.capability.payload;
      }
      if (this.reason !== undefined) body.reason = this.reason;
    }
    return body;
  }
}

export function isResourceError(value: unknown): value is ResourceError {
  return value instanceof ResourceError;
}
