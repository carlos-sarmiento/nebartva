import type { PowerSearchFilter } from "@astryxdesign/core/PowerSearch";
import type {
  Agent,
  Grant,
  Option,
  Request,
  ReleaseRequest,
  Service,
} from "./types.ts";
import { filterValues, passes } from "./search/match.ts";
import type { Group } from "./search/match.ts";
import { parseTime } from "./search/time.ts";

export type SortDirection = "ascending" | "descending";

export function duration(seconds: number) {
  if (seconds <= 0) return "Expired";
  if (seconds < 60) return `${Math.ceil(seconds)} sec`;
  if (seconds < 3600) return `${Math.ceil(seconds / 60)} min`;
  if (seconds < 86400) return `${Number((seconds / 3600).toFixed(1))} hr`;
  const days = Number((seconds / 86400).toFixed(1));
  return `${days} ${days === 1 ? "day" : "days"}`;
}
export function optionLabel(o: Option) {
  return `${o.standing ? "Standing" : duration(o.ttl_seconds || 0)} · ${o.scope}`;
}

// Sorts by value, then oldest first, then by ID, so ties are stable.
function sortBy<T extends { id: string }>(
  rows: readonly T[],
  value: (r: T) => string | number,
  direction: SortDirection,
  created: (r: T) => number,
) {
  return [...rows].sort((a, b) => {
    const x = value(a);
    const y = value(b);
    const delta = x < y ? -1 : x > y ? 1 : 0;
    return (
      (direction === "ascending" ? delta : -delta) ||
      created(a) - created(b) ||
      (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
    );
  });
}

// One approval-inbox row: a grant request or a grant release request.
export type InboxRow =
  | { id: string; kind: "access"; item: Request }
  | { id: string; kind: "release"; item: ReleaseRequest };
export type InboxSortKey =
  | "requested"
  | "kind"
  | "agent"
  | "service"
  | "capability"
  | "expires"
  | "purpose";
export function sortInbox(
  rows: InboxRow[],
  key: InboxSortKey,
  direction: SortDirection,
  serviceName: (id: string) => string,
) {
  const value = (r: InboxRow): string | number => {
    switch (key) {
      case "requested":
        return Date.parse(r.item.created_at);
      case "kind":
        return r.kind === "release"
          ? Infinity
          : r.item.options[0]?.standing
            ? Infinity
            : (r.item.options[0]?.ttl_seconds ?? 0);
      case "purpose":
        return r.kind === "access" ? r.item.purpose.toLocaleLowerCase() : "";
      case "agent":
        return r.item.agent_id;
      case "service":
        return serviceName(r.item.service_id).toLocaleLowerCase();
      case "capability":
        return (
          r.item.display?.title || r.item.canonical_type
        ).toLocaleLowerCase();
      case "expires":
        // Releases and open-ended requests never lapse, so they sort last.
        return r.kind === "access" && r.item.expires_at
          ? Date.parse(r.item.expires_at)
          : Infinity;
    }
  };
  return sortBy(rows, value, direction, (r) => Date.parse(r.item.created_at));
}

// ─── Active grants: filtered and sorted over the complete snapshot ───────

export const durationBuckets = [
  { value: "standing", label: "standing" },
  { value: "hour", label: "up to 1 hour" },
  { value: "day", label: "1–24 hours" },
  { value: "week", label: "1–7 days" },
  { value: "long", label: "over 7 days" },
];
/** The duration bucket a span of seconds falls in. */
export function bucket(seconds: number, standing: boolean) {
  if (standing) return "standing";
  return seconds <= 3600
    ? "hour"
    : seconds <= 86400
      ? "day"
      : seconds <= 604800
        ? "week"
        : "long";
}
// A grant with no recorded use has been idle since it was approved, so a
// freshly approved grant does not show up as long unused.
export function idleSince(g: Grant) {
  return g.last_used_at || g.starts_at;
}
const grantEnd = (g: Grant) =>
  g.expires_at ? Date.parse(g.expires_at) : Infinity;

const grantGroups: Record<string, Group> = {
  q: "text",
  agent: "set",
  service: "set",
  scope: "set",
  approved: "set",
  remaining: "set",
  lastused: "time",
  grant: "kind",
};
function grantValue(g: Grant, field: string, now: number): unknown {
  const end = grantEnd(g);
  switch (field) {
    case "q":
      return [
        g.id,
        g.canonical_type,
        g.display?.title || "",
        g.display?.summary || "",
      ];
    case "agent":
      return g.agent_id;
    case "service":
      return g.service_id;
    case "scope":
      return g.scope;
    case "approved":
      return bucket((end - Date.parse(g.starts_at)) / 1000, g.standing);
    case "remaining":
      return bucket((end - now) / 1000, g.standing);
    case "lastused":
      return idleSince(g);
    case "grant":
      return g.overridden ? ["overridden"] : [];
  }
  return null;
}
/** The live grants that pass every filter; tokens AND together. */
export function filterGrants(
  grants: readonly Grant[],
  filters: readonly PowerSearchFilter[],
  now: number,
) {
  return grants.filter(
    (g) =>
      (g.standing || grantEnd(g) > now) &&
      filters.every((f) =>
        passes(grantGroups[f.field] ?? "text", f, grantValue(g, f.field, now)),
      ),
  );
}
export type GrantSortKey =
  | "agent"
  | "service"
  | "capability"
  | "approved"
  | "remaining"
  | "lastused"
  | "scope";
export function sortGrants(
  grants: readonly Grant[],
  key: GrantSortKey,
  direction: SortDirection,
  serviceName: (id: string) => string,
) {
  const value = (g: Grant): string | number => {
    switch (key) {
      case "agent":
        return g.agent_id;
      case "service":
        return serviceName(g.service_id).toLocaleLowerCase();
      case "capability":
        return (g.display?.title || g.canonical_type).toLocaleLowerCase();
      case "scope":
        return g.scope;
      case "approved":
        return g.standing ? Infinity : grantEnd(g) - Date.parse(g.starts_at);
      case "remaining":
        return grantEnd(g);
      case "lastused":
        return Date.parse(idleSince(g));
    }
  };
  return sortBy(grants, value, direction, (g) => Date.parse(g.starts_at));
}

// ─── Registries: filtered over the complete snapshot ──────────────────────

/**
 * The canonical callback origin for an operator's entry, or null when it is
 * not a bare HTTPS origin. Case, a trailing slash, and the default port are
 * normalized away; paths, queries, fragments, and credentials are refused.
 */
export function callbackOrigin(value: string): string | null {
  try {
    const parsed = new URL(value.trim());
    if (
      parsed.protocol !== "https:" ||
      parsed.username ||
      parsed.password ||
      parsed.pathname !== "/" ||
      parsed.search ||
      parsed.hash ||
      /[?#]/.test(value.trim())
    )
      return null;
    return parsed.origin;
  } catch {
    return null;
  }
}
// Nebartva derives both service callbacks from the origin; services cannot
// choose other URLs.
export const validationCallbackURL = (origin: string) =>
  `${origin}/.well-known/nebartva/validate`;
export const revocationCallbackURL = (origin: string) =>
  `${origin}/.well-known/nebartva/revocations`;

export function registryKinds(item: Agent | Service): string[] {
  const kinds = [item.enabled ? "enabled" : "disabled"];
  if ("callback_origin" in item)
    kinds.push(
      !item.callback_last_checked_at
        ? "unchecked"
        : item.callback_healthy
          ? "healthy"
          : "unhealthy",
    );
  return kinds;
}
export function filterRegistry<T extends Agent | Service>(
  items: readonly T[],
  filters: readonly PowerSearchFilter[],
) {
  return items.filter((i) =>
    filters.every((f) =>
      f.field === "q"
        ? passes("text", f, [
            i.id,
            ...("callback_origin" in i
              ? [
                  i.display_name,
                  i.callback_origin,
                  i.validation_url,
                  i.revocation_url,
                ]
              : []),
          ])
        : passes("kind", f, registryKinds(i)),
    ),
  );
}

// ─── History endpoints: filters become server parameters ──────────────────

/**
 * The history request for a set of filters. Set fields send field=a,b for
 * is / is any of and field_not=a,b for is not / is none of; text sends q;
 * time after and before bound the window, the tightest bound winning.
 * Relative times resolve against now.
 */
export function historyParams(
  filters: readonly PowerSearchFilter[],
  now: number,
): URLSearchParams {
  const params = new URLSearchParams();
  let from = -Infinity;
  let until = Infinity;
  for (const f of filters) {
    const values = filterValues(f.value);
    if (f.field === "q") params.append("q", values[0] ?? "");
    else if (f.operator === "after" || f.operator === "before") {
      const parsed = parseTime(values[0] ?? "");
      const at =
        parsed && (parsed.kind === "rel" ? now - parsed.ms : parsed.ms);
      if (at == null) continue;
      if (f.operator === "after") from = Math.max(from, at);
      else until = Math.min(until, at);
    } else
      params.append(
        f.operator === "not" || f.operator === "out"
          ? `${f.field}_not`
          : f.field,
        values.join(","),
      );
  }
  if (from > -Infinity) params.set("from", new Date(from).toISOString());
  if (until < Infinity) params.set("until", new Date(until).toISOString());
  return params;
}
/** Whether the time filters leave an empty window. */
export function emptyWindow(params: URLSearchParams) {
  const from = params.get("from");
  const until = params.get("until");
  return !!from && !!until && Date.parse(from) > Date.parse(until);
}
