const deleteRefusals: Record<string, string> = {
  service_enabled: "Disable the service before deleting it.",
  service_has_active_grants:
    "This service still has active grants. Revoke them before deleting it.",
  service_has_pending_requests:
    "This service has pending access or release requests. Resolve them before deleting it.",
  service_revision_conflict_or_archived:
    "This service changed. Refresh and review it before deleting it.",
  service_still_referenced:
    "Startup policy still references this service. Remove those references before deleting it.",
  service_id_reserved: "Built-in Nebartva services cannot be deleted.",
  service_not_found:
    "This service no longer exists. Refresh to update the list.",
  agent_enabled: "Disable the agent before deleting it.",
  agent_has_active_grants:
    "The agent still holds an active grant. Revoke it before deleting the agent.",
  agent_has_pending_requests:
    "The agent has a pending request. Deny it, or let it expire, before deleting the agent.",
  agent_not_found: "This agent no longer exists. Refresh to update the list.",
};
export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`/operator/api/${path}`, {
    credentials: "same-origin",
    ...init,
  });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    const code = payload.error?.code;
    throw new Error(
      code === "group_not_allowed"
        ? "This account is not in a group allowed to use the Nebartva operator console."
        : code === "csrf_invalid"
          ? "This change was not confirmed for your current sign-in. Refresh the page and try again."
          : response.status === 401 || response.status === 403
            ? "Your operator session was rejected. Refresh to sign in again."
            : code === "policy_invalid" && payload.error?.message
              ? `Not saved: ${payload.error.message}`
              : code === "policy_revision_conflict"
                ? "The policy changed since this page loaded. Review the current values and try again."
                : code === "agent_still_referenced"
                  ? "A request signer still allows this agent. Remove it from the signer's allowed agents first."
                  : code === "registration_rejected"
                    ? "Registration could not be saved. Check the ID, keys, HTTPS callback origin, and credentials. IDs and service tokens must be unique."
                    : code === "decision_rejected"
                      ? "This request changed or expired. Refresh the inbox and try again."
                      : code && code in deleteRefusals
                        ? deleteRefusals[code]
                        : code
                          ? `Request failed: ${code.replaceAll("_", " ")}.`
                          : "Unable to reach Nebartva. Please try again.",
    );
  }
  return response.json();
}
