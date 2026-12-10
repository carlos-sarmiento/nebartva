/**
 * Operator groups: every field takes the operators of its value type, with
 * the same keys and words on every screen, so each stock token reads well
 * ("Service: is any of Almanac, SSH", "Requested: after 7d ago", "Grant: is
 * overridden"). Keys are URL API.
 */
import type { ComponentProps } from "react";
import { Icon } from "@astryxdesign/core/Icon";
import type {
  EnumItem,
  OperatorValue,
  PowerSearchField,
  PowerSearchOperator,
} from "@astryxdesign/core/PowerSearch";
import type { Group } from "./match";
import { timeWords } from "./time";
import { identityName } from "../status";
import { TimeEditor } from "./TimeEditor";

/** An Astryx semantic icon name (calendar, clock) or an SVG component. */
export type IconSource = ComponentProps<typeof Icon>["icon"];

const groups = new WeakMap<PowerSearchField, Group>();
export const groupOf = (f: PowerSearchField | undefined): Group =>
  (f && groups.get(f)) || "text";

const op = (
  key: string,
  label: string,
  value: OperatorValue,
): PowerSearchOperator => ({ key, label, value });

/** A value from a closed set: is, is not, is any of, is none of. */
export function setOps(values: readonly EnumItem[]): PowerSearchOperator[] {
  return [
    op("is", "is", { type: "enum", values }),
    op("not", "is not", { type: "enum", values }),
    op("in", "is any of", { type: "enum_list", values }),
    op("out", "is none of", { type: "enum_list", values }),
  ];
}

const timeValue: OperatorValue = {
  type: "custom",
  Editor: TimeEditor,
  getString: timeWords,
};

/** A timestamp: after or before a date, or a relative time such as 7d. */
export function timeOps(): PowerSearchOperator[] {
  return [op("after", "after", timeValue), op("before", "before", timeValue)];
}

/**
 * Builds a field and records its group. The icon names the field's
 * category and shows in the field menu.
 */
export function field(
  group: Group,
  key: string,
  label: string,
  icon: IconSource,
  operators: PowerSearchOperator[],
  extra: Partial<PowerSearchField> = {},
): PowerSearchField {
  const f: PowerSearchField = {
    key,
    label,
    icon: <Icon icon={icon} size="sm" color="secondary" />,
    operators,
    defaultOperator: operators[0]?.key,
    ...extra,
  };
  groups.set(f, group);
  return f;
}

/** Free text over several columns: the content-search field. */
export function textField(description: string): PowerSearchField {
  return field(
    "text",
    "q",
    "Text",
    "search",
    [op("contains", "contains", { type: "string" })],
    { description },
  );
}

/** Set values whose labels are the values themselves. */
export const items = (values: readonly string[]): EnumItem[] =>
  values.map((value) => ({ value, label: value }));

/** Reference ids stay distinct from labels; unknown historical ids remain searchable. */
export function referenceOps(
  values: readonly { id: string; label: string }[],
): PowerSearchOperator[] {
  const source = {
    search: (query: string) => {
      const matches = values.filter((v) =>
        `${v.label} ${v.id}`.toLowerCase().includes(query.toLowerCase()),
      );
      return query && !values.some((v) => v.id === query)
        ? [...matches, { id: query, label: identityName(query) }]
        : [...matches];
    },
    bootstrap: () => [...values],
  };
  return [
    op("is", "is", { type: "entity_list", searchSource: source }),
    op("not", "is not", { type: "entity_list", searchSource: source }),
    op("in", "is any of", { type: "entity_list", searchSource: source }),
    op("out", "is none of", { type: "entity_list", searchSource: source }),
  ];
}
