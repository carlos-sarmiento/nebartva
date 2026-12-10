/**
 * Browser-side matching for PowerSearch filters, by operator group. Used
 * only over complete results (the snapshot); paged history filters run on
 * the server instead.
 */
import type { PowerSearchFilter } from "@astryxdesign/core/PowerSearch";
import { parseTime, timeAt } from "./time.ts";

export type Group = "set" | "kind" | "string" | "time" | "text";

export const filterValues = (v: PowerSearchFilter["value"]): string[] =>
  v.type === "string" || v.type === "enum" || v.type === "custom"
    ? [v.value]
    : v.type === "string_list" || v.type === "enum_list"
      ? [...v.value]
      : v.type === "entity_list"
        ? v.value.map((e) => e.id)
        : [];

/**
 * Whether a row's value passes a filter, by the field's group. `actual` is
 * a string, a list of strings (kinds), an ISO time, or null for no value.
 */
export function passes(
  group: Group,
  f: PowerSearchFilter,
  actual: unknown,
): boolean {
  const vs = filterValues(f.value);
  const list =
    actual == null
      ? []
      : Array.isArray(actual)
        ? (actual as string[])
        : [String(actual)];
  switch (group) {
    case "set":
    case "kind": {
      const has = (v: string) =>
        list.some((a) => a.toLowerCase() === v.toLowerCase());
      if (f.operator === "is" || f.operator === "in") return vs.some(has);
      return !vs.some(has);
    }
    case "string":
    case "text": {
      const a = list.join(" ").toLowerCase();
      const v = (vs[0] ?? "").toLowerCase();
      if (f.operator === "is") return list.some((x) => x.toLowerCase() === v);
      if (f.operator === "not") return !list.some((x) => x.toLowerCase() === v);
      if (f.operator === "prefix")
        return list.some((x) => x.toLowerCase().startsWith(v));
      return a.includes(v);
    }
    case "time": {
      if (typeof actual !== "string") return false;
      const at = timeAt(parseTime(vs[0] ?? ""));
      if (at == null) return true;
      const t = Date.parse(actual);
      return f.operator === "after" ? t >= at : t < at;
    }
  }
}
