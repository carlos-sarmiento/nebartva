import type { Page } from "@playwright/test";
const t = (m: number) => new Date(Date.now() + m * 60000).toISOString();
const service = {
  id: "documents",
  revision: 1,
  display_name: "Document service",
  callback_origin: "https://documents.example",
  validation_url: "https://documents.example/.well-known/nebartva/validate",
  revocation_url: "https://documents.example/.well-known/nebartva/revocations",
  expose_session_id: false,
  expose_principal_on_denial: false,
  list_agents: false,
  revocation_backlog: 3,
  revocation_abandoned: 2,
  enabled: true,
  active_token_count: 2,
  callback_healthy: false,
  callback_last_checked_at: t(-20),
  callback_error: "Callback returned HTTP 503",
};
const agent = { id: "research-assistant", enabled: true, active_key_count: 2 };
const request = {
  id: "22222222-3333-4444-8555-666666666666",
  agent_id: agent.id,
  service_id: service.id,
  canonical_type: "documents.read",
  display: {
    title: "Read quarterly financial documents",
    summary: "Access to the finance reports folder",
  },
  purpose: "Prepare a quarterly comparison for review",
  options: [{ scope: "agent", standing: false, ttl_seconds: 3600 }],
  decision_nonce: "fixture",
  created_at: t(-30),
  expires_at: t(60),
  notification_state: "delivered",
};
const grant = {
  id: "33333333-4444-4555-8666-777777777777",
  agent_id: agent.id,
  service_id: service.id,
  scope: "agent",
  canonical_type: "documents.read",
  display: request.display,
  standing: false,
  starts_at: t(-50),
  expires_at: t(10),
  last_used_at: t(-4),
};
export const snapshot = {
  csrf: "fixture",
  operator: {
    principal: "human:00000000-0000-7000-8000-000000000001",
    name: "Carlos Sarmiento",
  },
  snapshot: {
    services: [
      service,
      {
        ...service,
        id: "archive",
        display_name: "Archive service",
        enabled: false,
        callback_healthy: true,
        revocation_abandoned: 0,
      },
    ],
    agents: [
      agent,
      { id: "retired-assistant", enabled: false, active_key_count: 0 },
    ],
    pending_requests: [request],
    pending_releases: [
      {
        ...request,
        id: "release-fixture",
        grant_id: grant.id,
        requested_by: "agent",
      },
    ],
    active_grants: [
      grant,
      { ...grant, id: "standing-grant", standing: true, overridden: true },
    ],
    principal_issuers: [
      {
        id: "relay",
        runtime_id: "main",
        enabled: true,
        agent_id_prefix: "token:",
        active_key_count: 1,
      },
    ],
    issuer_principals: [
      {
        id: "token:11111111-2222-4333-8444-555555555555",
        enabled: true,
        issuer_id: "relay",
      },
    ],
  },
};
export const requests = [
  "approved",
  "denied",
  "pending",
  "expired",
  "cancelled",
].map((status, i) => ({
  ...request,
  id: `request-${i}`,
  kind: "access",
  origin: "agent",
  status,
  requested_option: request.options[0],
  decided_at: status === "pending" ? undefined : t(-10),
  decided_by: "human:00000000-0000-7000-8000-000000000001",
  decided_by_name: "Carlos Sarmiento",
  grant_id: grant.id,
  grant_state: "active",
}));
export const auths = ["allow", "deny"].map((decision, i) => ({
  id: `auth-${i}`,
  created_at: t(-i * 5),
  service_id: service.id,
  agent_id: agent.id,
  scope: "agent",
  decision,
  reason: decision === "allow" ? "grant_matched" : "no_matching_grant",
  grant_id: grant.id,
  correlation_id: "corr-1",
}));

export async function mockAPI(page: Page) {
  const mutations: { path: string; body: Record<string, unknown> }[] = [];
  await page.route("**/operator/api/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.method() === "POST") {
      mutations.push({ path, body: request.postDataJSON() });
      return route.fulfill({ json: {} });
    }
    return route.fulfill({
      json: path.endsWith("snapshot")
        ? snapshot
        : path.endsWith("requests")
          ? { items: requests, next_cursor: "fixture-next-page" }
          : path.endsWith("authorizations")
            ? { items: auths, next_cursor: "fixture-next-page" }
            : { public_keys: ["A".repeat(43)] },
    });
  });
  return mutations;
}
