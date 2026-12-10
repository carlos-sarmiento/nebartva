export type Display = { title?: string; summary?: string };
export type Option = {
  label?: string;
  scope: string;
  standing: boolean;
  ttl_seconds?: number;
};
export type Request = {
  id: string;
  agent_id: string;
  service_id: string;
  canonical_type: string;
  additional_data?: unknown;
  display?: Display;
  purpose: string;
  // "service" for a service identity: its only option is a standing agent grant.
  owner_kind?: "agent" | "service";
  options: Option[];
  decision_nonce: string;
  created_at: string;
  expires_at?: string;
  notification_state: string;
};
export type ReleaseRequest = {
  id: string;
  grant_id: string;
  agent_id: string;
  service_id: string;
  requested_by: "agent" | "service";
  canonical_type: string;
  display?: Display;
  decision_nonce: string;
  created_at: string;
};
export type Grant = {
  id: string;
  agent_id: string;
  owner_kind?: "agent" | "service";
  service_id: string;
  scope: string;
  canonical_type: string;
  display?: Display;
  standing: boolean;
  overridden?: boolean;
  override_of?: "finite" | "standing";
  starts_at: string;
  expires_at?: string;
  last_used_at?: string;
};
export type Service = {
  id: string;
  revision: number;
  display_name: string;
  // The stored callback origin. Both callback URLs are derived from it by
  // Nebartva and are read-only.
  callback_origin: string;
  validation_url: string;
  revocation_url: string;
  // Whether the service may ask for the raw session ID in a verified
  // principal (include_session_id).
  expose_session_id: boolean;
  // Whether a relay service may ask for the verified principal on denials
  // (include_principal_on_denial).
  expose_principal_on_denial: boolean;
  // Whether the service may read every registered agent ID through
  // GET /v1/agents.
  list_agents: boolean;
  revocation_backlog: number;
  revocation_abandoned: number;
  enabled: boolean;
  active_token_count: number;
  callback_healthy: boolean;
  callback_last_checked_at?: string;
  callback_last_success_at?: string;
  callback_error?: string;
};
export type Agent = {
  id: string;
  enabled: boolean;
  active_key_count: number;
};
// An approval feed reader. Its credential is never returned after it is
// issued; last_read_at counts reads since Nebartva last started.
export type ApprovalReader = {
  id: string;
  // Operator-written display text; "" when none was set.
  description: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
  token_rotated_at: string;
  last_read_at?: string;
};
export type IssuedReaderCredential = { reader_id: string; token: string };
// The operator policy: settings imported once from configuration and then
// managed in the console. Signer and issuer entries hold public keys only.
export type RequestSigner = {
  id: string;
  enabled: boolean;
  allow_relay: boolean;
  public_keys: string[];
  // Empty allows any agent; runtimes still apply.
  allowed_agents: string[];
  allowed_runtimes: string[];
};
export type PrincipalIssuerPolicy = {
  id: string;
  enabled: boolean;
  public_keys: string[];
  agent_id_prefix: string;
  runtime_id: string;
};
export type Policy = {
  request_signers: RequestSigner[];
  principal_issuers: PrincipalIssuerPolicy[];
  ikat_approver_user_ids: string[];
  audit_excluded_event_services: string[];
  reject_agent_scope_checks: boolean;
  requests: {
    // 0 keeps pending requests open with no deadline.
    lifetime_seconds: number;
    maximum_purpose_bytes: number;
    maximum_payload_bytes: number;
    maximum_payload_depth: number;
    maximum_approval_options: number;
    // 0 means the 30 second default.
    validation_timeout_seconds: number;
  };
};
export type PolicyView = {
  revision: number;
  policy: Policy;
  request_attestation_configured: boolean;
  ikat_configured: boolean;
};
export type IssuerPrincipal = {
  id: string;
  enabled: boolean;
  issuer_id: string;
};
export type PrincipalIssuer = {
  id: string;
  enabled: boolean;
  agent_id_prefix: string;
  runtime_id: string;
  active_key_count: number;
};
// A first-party service's own identity, service.<service_id>. Services enroll
// their keys themselves; the console enables, disables, and deletes.
export type ServiceIdentity = {
  id: string;
  enabled: boolean;
  enrolled_by: "operator" | "self";
  active_key_count: number;
  etag: string;
  created_at: string;
  updated_at: string;
};
export type Authorization = {
  id: string;
  created_at: string;
  service_id: string;
  agent_id: string;
  scope: string;
  decision: string;
  reason: string;
  grant_id: string;
  correlation_id: string;
};
export type Snapshot = {
  pending_requests: Request[] | null;
  pending_releases: ReleaseRequest[] | null;
  active_grants: Grant[] | null;
  services: Service[] | null;
  agents: Agent[] | null;
  principal_issuers?: PrincipalIssuer[] | null;
  issuer_principals?: IssuerPrincipal[] | null;
  service_identities?: ServiceIdentity[] | null;
};
// The verified human using the console. principal is the stable
// "human:<subject>" every action records; name is display text only.
export type OperatorIdentity = { principal: string; name: string };
export type SnapshotResponse = {
  csrf: string;
  operator: OperatorIdentity;
  snapshot: Snapshot;
};
export type HistoryPage = { items: Authorization[]; next_cursor?: string };
export type RequestStatus =
  "pending" | "approved" | "denied" | "expired" | "cancelled";
export type RequestRecord = {
  // A grant request, or a request to release a grant early.
  kind: "access" | "release";
  id: string;
  created_at: string;
  agent_id: string;
  service_id: string;
  origin: "agent" | "service";
  purpose: string;
  canonical_type: string;
  display?: Display;
  requested_option?: Option;
  status: RequestStatus;
  expires_at?: string;
  decided_by: string;
  // Display name for decided_by when the server knows it; never an identity.
  decided_by_name?: string;
  decided_at?: string;
  selected_option?: Option;
  grant_id: string;
  grant_state: "" | "active" | "revoked" | "expired";
};
export type RequestPage = { items: RequestRecord[]; next_cursor?: string };
