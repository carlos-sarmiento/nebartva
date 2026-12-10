/**
 * The address is the source of truth for the open tab and its filters:
 * `#grants?service.in=ssh,almanac&q=read`. Switching tabs pushes a history
 * entry; filter changes replace the current one, so Back and Forward move
 * between tabs and never undo a filter. Each tab keeps its last query for
 * the rest of the visit.
 */
import { useCallback, useMemo, useSyncExternalStore } from "react";
import type {
  PowerSearchConfig,
  PowerSearchFilter,
} from "@astryxdesign/core/PowerSearch";
import { filtersToSearch, searchToFilters } from "./url-filters.ts";
import type { CodecOptions } from "./url-filters.ts";

export type Route = { tab: string; query: string };

export function parseRoute(hash: string): Route {
  const raw = hash.replace(/^#/, "");
  const q = raw.indexOf("?");
  return q === -1
    ? { tab: raw, query: "" }
    : { tab: raw.slice(0, q), query: raw.slice(q + 1) };
}

const href = (r: Route) => `#${r.tab}${r.query ? `?${r.query}` : ""}`;

let route = parseRoute(location.hash);
const listeners = new Set<() => void>();
const lastQuery: Record<string, string> = {};
function update(next: Route) {
  if (next.tab === route.tab && next.query === route.query) return;
  route = next;
  for (const l of listeners) l();
}
window.addEventListener("hashchange", () => update(parseRoute(location.hash)));

export function useRoute(): Route {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => route,
  );
}

/** Opens a tab, with the query it last had in this visit. */
export function openTab(tab: string) {
  lastQuery[route.tab] = route.query;
  const next = { tab, query: lastQuery[tab] ?? "" };
  history.pushState(null, "", href(next));
  update(next);
}

function replaceQuery(query: string) {
  const next = { tab: route.tab, query };
  history.replaceState(null, "", href(next));
  update(next);
}

/**
 * A tab's filters, read from the address. config and opts must be stable
 * (module scope). rejected names parameters the config could not take.
 */
const EMPTY_OPTIONS: CodecOptions = {};

export function useUrlFilters(
  config: PowerSearchConfig,
  opts: CodecOptions = EMPTY_OPTIONS,
) {
  const { query } = useRoute();
  const decoded = useMemo(
    () => searchToFilters(config, query, opts),
    [config, query, opts],
  );
  const setFilters = useCallback(
    (next: readonly PowerSearchFilter[]) =>
      replaceQuery(filtersToSearch(config, next, {}, opts)),
    [config, opts],
  );
  return {
    filters: decoded.filters,
    setFilters,
    rejected: decoded.rejected,
    query,
  };
}
