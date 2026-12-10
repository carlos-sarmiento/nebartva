import { ResourceError } from "./errors.ts";
import { isObject } from "./json.ts";
import type { Principal } from "./types.ts";

/** A registered agent ID, or an issuer prefix, a dot, and a suffix (`ilekun.clover-laptop`). */
export const AGENT_ID = /^(?:[a-z0-9][a-z0-9_-]{0,63}|[a-z0-9][a-z0-9_-]{0,62}\.[a-z0-9-]{1,64})$/;
/** The agent ID prefix of every Nebartva service identity, for example `service.binder`. */
export const SERVICE_IDENTITY_PREFIX = "service.";

/**
 * Whether `agentId` names a Nebartva service identity. A service identity
 * calls a service's HTTP API; it is refused on MCP paths.
 */
export function isServiceIdentityId(agentId: string): boolean {
  return agentId.startsWith(SERVICE_IDENTITY_PREFIX);
}

export const RUNTIME_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const SERVICE_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const PRINCIPAL_KEYS = new Set(["agent_id", "runtime_id", "session_fingerprint", "relay_id"]);
/** The longest raw session ID, in UTF-8 bytes. */
export const MAX_SESSION_ID_BYTES = 512;
const encoder = new TextEncoder();

/**
 * Validate the verified principal of an allow or a successful authentication:
 * exactly `agent_id`, `runtime_id`, `session_fingerprint`, and optional
 * `relay_id`. With `includeSessionId` it must also carry `session_id`, a
 * non-empty string of at most 512 UTF-8 bytes; without it a `session_id` is
 * invalid. Throws `principal_invalid`.
 */
export function parsePrincipal(value: unknown, includeSessionId = false): Principal {
  if (
    !isObject(value) ||
    !Object.keys(value).every((key) => PRINCIPAL_KEYS.has(key) || (includeSessionId && key === "session_id")) ||
    (includeSessionId &&
      (typeof value.session_id !== "string" ||
        value.session_id === "" ||
        encoder.encode(value.session_id).length > MAX_SESSION_ID_BYTES)) ||
    typeof value.agent_id !== "string" ||
    !AGENT_ID.test(value.agent_id) ||
    typeof value.runtime_id !== "string" ||
    !RUNTIME_ID.test(value.runtime_id) ||
    typeof value.session_fingerprint !== "string" ||
    value.session_fingerprint === "" ||
    (Object.hasOwn(value, "relay_id") && typeof value.relay_id !== "string")
  ) {
    throw new ResourceError("principal_invalid", "invalid principal");
  }
  const principal: Principal = {
    agentId: value.agent_id,
    runtimeId: value.runtime_id,
    sessionFingerprint: value.session_fingerprint,
  };
  if (typeof value.relay_id === "string") principal.relayId = value.relay_id;
  if (includeSessionId) principal.sessionId = value.session_id as string;
  return principal;
}
