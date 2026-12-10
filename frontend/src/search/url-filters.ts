/**
 * PowerSearch filters <-> a readable query string, driven by the config.
 *
 * One parameter per token, in token order:
 *
 *   field=value              the field's default operator
 *   field.op=value           any other operator
 *   field=a,b,c              list values (enum_list, string_list, entity_list)
 *   field=op                 a field whose operators all take no value
 *                            (rare: prefer set operators)
 *   field.op                 a no-value operator on a field that also has
 *                            valued ones (assignee.none)
 *   field=2026-10-28         date_absolute, as a UTC calendar date
 *   time.after=7d            a custom value, canonicalized by opts.custom
 *   ?all                     a bare flag (passthrough with no value)
 *
 * Values are percent-encoded one by one, so a comma inside a value is %2C
 * and never splits a list. Anything the config can't take is returned in
 * `rejected` so the screen can say what it ignored instead of failing.
 */
import type {
  FilterValue,
  PowerSearchConfig,
  PowerSearchEntity,
  PowerSearchField,
  PowerSearchFilter,
  PowerSearchOperator,
} from "@astryxdesign/core/PowerSearch";

export interface CodecOptions {
  /** Rebuilds an entity_list value's {id, label} from its id; undefined rejects it. */
  entity?: Record<string, (id: string) => PowerSearchEntity | undefined>;
  /** Parameters that belong to the page, not the search (sort, mode). */
  passthrough?: readonly string[];
  /** Canonicalizes a custom value read from the address; null rejects it. */
  custom?: Record<string, (raw: string) => string | null>;
  /** Fields whose operator is always written (time.after=2d, never time=2d). */
  explicit?: readonly string[];
}

const enc = (s: string) => encodeURIComponent(s);
const dec = (s: string) => decodeURIComponent(s.replace(/\+/g, " "));

function defaultOp(field: PowerSearchField): PowerSearchOperator | undefined {
  return (
    field.operators.find((o) => o.key === field.defaultOperator) ??
    field.operators[0]
  );
}

const allEmpty = (field: PowerSearchField) =>
  field.operators.every((o) => o.value.type === "empty");

function isoDate(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString().slice(0, 10);
}

function encodeValue(value: FilterValue): string | null {
  switch (value.type) {
    case "empty":
      return null;
    case "string":
    case "enum":
    case "date_relative":
    case "time":
    case "custom":
      return enc(value.value);
    case "integer":
    case "float":
      return String(value.value);
    case "string_list":
    case "enum_list":
      return value.value.map(enc).join(",");
    case "entity_list":
      return value.value.map((e) => enc(e.id)).join(",");
    case "date_absolute":
      return isoDate(value.unixSeconds);
    case "date_range":
    case "nested":
      // No readable form; screens that need them keep a custom codec.
      return enc(JSON.stringify(value.value));
  }
}

/** The query string (without "?") for filters, plus passthrough params. */
export function filtersToSearch(
  config: PowerSearchConfig,
  filters: readonly PowerSearchFilter[],
  extra: Record<string, string> = {},
  opts: CodecOptions = {},
): string {
  const parts: string[] = [];
  for (const f of filters) {
    const field = config.fields.find((x) => x.key === f.field);
    if (!field) continue;
    if (f.value.type === "empty") {
      parts.push(
        allEmpty(field)
          ? `${enc(field.key)}=${enc(f.operator)}`
          : `${enc(field.key)}.${enc(f.operator)}`,
      );
      continue;
    }
    const implied =
      f.operator === defaultOp(field)?.key &&
      !opts.explicit?.includes(field.key);
    const name = implied ? field.key : `${field.key}.${f.operator}`;
    parts.push(`${enc(name)}=${encodeValue(f.value) ?? ""}`);
  }
  for (const [k, v] of Object.entries(extra))
    if (v) parts.push(v === "1" ? enc(k) : `${enc(k)}=${enc(v)}`);
  return parts.join("&");
}

function decodeValue(
  op: PowerSearchOperator,
  raw: string,
  entity?: (id: string) => PowerSearchEntity | undefined,
  custom?: (raw: string) => string | null,
): FilterValue | null {
  const t = op.value;
  const list = () => raw.split(",").filter(Boolean).map(dec);
  switch (t.type) {
    case "empty":
      return { type: "empty" };
    case "string": {
      const v = dec(raw);
      return v ? { type: "string", value: v } : null;
    }
    case "enum": {
      const v = dec(raw);
      return t.values.some((e) => e.value === v)
        ? { type: "enum", value: v }
        : null;
    }
    case "enum_list": {
      const vs = list();
      return vs.length && vs.every((v) => t.values.some((e) => e.value === v))
        ? { type: "enum_list", value: vs }
        : null;
    }
    case "string_list": {
      const vs = list();
      return vs.length ? { type: "string_list", value: vs } : null;
    }
    case "entity_list": {
      const es = list().map((id) => entity?.(id));
      return es.length && es.every(Boolean)
        ? { type: "entity_list", value: es as PowerSearchEntity[] }
        : null;
    }
    case "integer":
    case "float": {
      const n = Number(raw);
      if (!Number.isFinite(n) || (t.type === "integer" && !Number.isInteger(n)))
        return null;
      if (
        (t.minValue != null && n < t.minValue) ||
        (t.maxValue != null && n > t.maxValue)
      )
        return null;
      return { type: t.type, value: n };
    }
    case "date_absolute": {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(raw)) return null;
      const ms = Date.parse(`${raw}T00:00:00Z`);
      return Number.isNaN(ms)
        ? null
        : { type: "date_absolute", unixSeconds: ms / 1000 };
    }
    case "date_relative":
      return { type: "date_relative", value: dec(raw) };
    case "custom": {
      const v = custom ? custom(dec(raw)) : dec(raw);
      return v ? { type: "custom", value: v } : null;
    }
    default:
      return null;
  }
}

export interface Decoded {
  filters: PowerSearchFilter[];
  /** Parameters as written in the address that the config couldn't take. */
  rejected: string[];
  /** Passthrough parameters, decoded. */
  extra: Record<string, string>;
}

/** Filters from a raw query string (no "?"), in parameter order. */
export function searchToFilters(
  config: PowerSearchConfig,
  search: string,
  opts: CodecOptions = {},
): Decoded {
  const filters: PowerSearchFilter[] = [];
  const rejected: string[] = [];
  const extra: Record<string, string> = {};
  for (const part of search.split("&")) {
    if (!part) continue;
    const eq = part.indexOf("=");
    const name = dec(eq === -1 ? part : part.slice(0, eq));
    const raw = eq === -1 ? "" : part.slice(eq + 1);
    if (opts.passthrough?.includes(name)) {
      extra[name] = eq === -1 ? "1" : dec(raw);
      continue;
    }
    const dot = name.indexOf(".");
    const field = config.fields.find(
      (f) => f.key === (dot === -1 ? name : name.slice(0, dot)),
    );
    if (!field) {
      rejected.push(part);
      continue;
    }
    let op: PowerSearchOperator | undefined;
    let valueRaw = raw;
    if (dot !== -1)
      op = field.operators.find((o) => o.key === name.slice(dot + 1));
    else if (allEmpty(field)) {
      op = field.operators.find((o) => o.key === dec(raw));
      valueRaw = "";
    } else op = defaultOp(field);
    const value = op
      ? decodeValue(
          op,
          valueRaw,
          opts.entity?.[field.key],
          opts.custom?.[field.key],
        )
      : null;
    if (!op || !value) {
      rejected.push(part);
      continue;
    }
    filters.push({ field: field.key, operator: op.key, value });
  }
  return { filters, rejected, extra };
}
