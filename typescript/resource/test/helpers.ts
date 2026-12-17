import { loadConfig } from "../src/index.ts";
import type { ResourceConfig, Transport, TransportRequest } from "../src/index.ts";

export const SERVICE_TOKEN = "synthetic-service-token-000000000000000";
export const VALIDATION_TOKEN = "synthetic-validation-token-0000000000000";
export const ATTESTATION = "synthetic.request.attestation";
export const NOW = 1788100000;
export const PRINCIPAL = { agent_id: "agent-a", runtime_id: "agent-runtime", session_fingerprint: "synthetic-session-fingerprint" };

export function config(overrides: Record<string, unknown> = {}): ResourceConfig {
  return loadConfig({
    authority_url: "https://nebartva.example",
    service_id: "example",
    service_token: SERVICE_TOKEN,
    validation_token: VALIDATION_TOKEN,
    ...overrides,
  });
}

export function allow(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: "nebartva.request-authorization.v1",
    allowed: true,
    grant_id: "synthetic-grant",
    scope: "agent",
    expires_at: null,
    retry: false,
    principal: PRINCIPAL,
    ...extra,
  };
}

export function authenticated(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: "nebartva.request-authentication.v1",
    authenticated: true,
    agent_id: "agent-a",
    expires_at: NOW + 30,
    retry: false,
    principal: PRINCIPAL,
    ...extra,
  };
}

/** A fake authority that answers by endpoint and records every request. */
export function fakeAuthority(answer: (request: TransportRequest) => { status?: number; body: unknown } | Promise<{ status?: number; body: unknown }>) {
  const sent: Array<TransportRequest & { json: any }> = [];
  const transport: Transport = async (request) => {
    sent.push({ ...request, json: request.body === undefined ? undefined : JSON.parse(request.body) });
    const { status = 200, body } = await answer(request);
    return { status, body: typeof body === "string" ? body : JSON.stringify(body) };
  };
  return { sent, transport };
}

/** Answers allow on /v1/request-authorize and authenticated on /v1/request-authenticate. */
export function allowingAuthority() {
  return fakeAuthority((request) => ({
    body: request.url.endsWith("/v1/request-authenticate") ? authenticated() : allow(),
  }));
}

export const clock = () => NOW * 1000;
