import type { RequestStatus } from "./types.ts";

export type Tone =
  "warning" | "info" | "success" | "danger" | "uncertain" | "neutral";
export type StatusSpec = {
  label: string;
  tone: Tone;
  icon: "clock" | "success" | "error" | "info" | "warning" | "stop";
};
export const humanize = (value: string) => {
  const words = value.replace(/[_.-]+/g, " ").trim();
  return words ? words[0].toUpperCase() + words.slice(1) : "Unknown";
};
export const requestStatuses: Record<RequestStatus, StatusSpec> = {
  pending: { label: "Pending", tone: "warning", icon: "clock" },
  approved: { label: "Granted", tone: "success", icon: "success" },
  denied: { label: "Denied", tone: "danger", icon: "error" },
  expired: { label: "Expired", tone: "neutral", icon: "clock" },
  cancelled: { label: "Cancelled", tone: "neutral", icon: "stop" },
};
export const registrationStatuses: Record<string, StatusSpec> = {
  enabled: { label: "Enabled", tone: "success", icon: "success" },
  disabled: { label: "Disabled", tone: "neutral", icon: "stop" },
  healthy: { label: "Healthy", tone: "success", icon: "success" },
  unhealthy: { label: "Unhealthy", tone: "danger", icon: "error" },
  unchecked: { label: "Not checked", tone: "neutral", icon: "clock" },
};
export const grantStatuses: Record<string, StatusSpec> = {
  standing: { label: "Standing", tone: "info", icon: "info" },
  overridden: { label: "Overridden", tone: "uncertain", icon: "warning" },
  active: { label: "Active", tone: "success", icon: "success" },
  revoked: { label: "Revoked", tone: "neutral", icon: "stop" },
  expired: requestStatuses.expired,
};
export function statusSpec(
  value: string,
  kind:
    | "access"
    | "release"
    | "registration"
    | "grant"
    | "authorization" = "access",
): StatusSpec {
  if (kind === "authorization") {
    if (value === "allow")
      return { ...requestStatuses.approved, label: "Allowed" };
    if (value === "deny") return { ...requestStatuses.denied, label: "Denied" };
  }
  if (kind === "registration" && Object.hasOwn(registrationStatuses, value))
    return registrationStatuses[value];
  if (kind === "grant" && Object.hasOwn(grantStatuses, value))
    return grantStatuses[value];
  if (kind === "access" || kind === "release") {
    const spec = Object.hasOwn(requestStatuses, value)
      ? requestStatuses[value as RequestStatus]
      : undefined;
    if (spec)
      return kind === "release" && (value === "approved" || value === "denied")
        ? {
            ...spec,
            label: value === "approved" ? "Released" : "Kept",
            tone: value === "approved" ? "success" : "neutral",
          }
        : spec;
  }
  return { label: humanize(value), tone: "neutral", icon: "info" };
}
export function identityName(id: string) {
  if (!id) return "Unknown identity";
  // A service identity, service.<service_id>.
  if (/^service\.[a-z0-9][a-z0-9_-]*$/.test(id))
    return `${humanize(id.slice("service.".length))} service`;
  // A gateway-verified human without a known display name.
  if (id.startsWith("human:") && id.length > "human:".length)
    return `User ${id.slice("human:".length, "human:".length + 8)}`;
  if (
    /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(id)
  ) {
    const prefix = id.split(/[:.]/)[0];
    return prefix === id ? "Agent identity" : `${humanize(prefix)} identity`;
  }
  return humanize(id);
}
export const formatCount = (n: number) => n.toLocaleString();
export function ageTone(seconds: number, warning = 1800, danger = 7200): Tone {
  return seconds >= danger
    ? "danger"
    : seconds >= warning
      ? "warning"
      : "neutral";
}
