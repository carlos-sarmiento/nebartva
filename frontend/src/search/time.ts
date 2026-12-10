/**
 * Timestamp filter values: a relative time typed and parsed (23d, 7h, 9m,
 * 2w) or a calendar date (2026-10-28), stored as that short canonical text.
 * PowerSearch shows its own date_relative values as raw codes ("7d_ago"), so
 * time fields use a custom value whose words this module supplies.
 */

/** The instant relative times count back from; tests may replace it. */
export let now = () => Date.now();
export function setNow(fn: () => number) {
  now = fn;
}

export type Parsed = { kind: "rel" | "abs"; canon: string; ms: number };

const UNITS: Record<string, { ms: number; one: string }> = {
  m: { ms: 60_000, one: "minute" },
  h: { ms: 3_600_000, one: "hour" },
  d: { ms: 86_400_000, one: "day" },
  w: { ms: 604_800_000, one: "week" },
};

const unitOf = (u: string): string | null => {
  const s = u.toLowerCase();
  if (/^(m|min|mins|minutes?)$/.test(s)) return "m";
  if (/^(h|hr|hrs|hours?)$/.test(s)) return "h";
  if (/^(d|days?)$/.test(s)) return "d";
  if (/^(w|wk|wks|weeks?)$/.test(s)) return "w";
  return null;
};

/** "23d", "7 h", "9 minutes ago", "2026-10-28" → a canonical value; else null. */
export function parseTime(input: string): Parsed | null {
  const s = input.trim().replace(/\s+ago$/i, "");
  const rel = /^(\d{1,4})\s*([a-z]+)$/i.exec(s);
  if (rel) {
    const u = unitOf(rel[2]);
    const n = Number(rel[1]);
    if (!u || n <= 0) return null;
    return { kind: "rel", canon: `${n}${u}`, ms: n * UNITS[u].ms };
  }
  const abs = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (abs) {
    const d = new Date(Number(abs[1]), Number(abs[2]) - 1, Number(abs[3]));
    if (
      Number.isNaN(d.getTime()) ||
      d.getMonth() !== Number(abs[2]) - 1 ||
      d.getFullYear() !== Number(abs[1]) ||
      d.getDate() !== Number(abs[3])
    )
      return null;
    return { kind: "abs", canon: s, ms: d.getTime() };
  }
  return null;
}

/** Reads a time value from the address: its canonical text, or null. */
export const timeCodec = (raw: string): string | null =>
  parseTime(raw)?.canon ?? null;

/** The instant a value names: a relative time counts back from now(). */
export function timeAt(p: Parsed | null): number | null {
  if (!p) return null;
  return p.kind === "rel" ? now() - p.ms : p.ms;
}

export const dateWords = (ms: number) =>
  new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
  }).format(ms);
export const whenWords = (ms: number) =>
  new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(ms);

/** The token's words: "7d ago", "Oct 28, 2026". */
export function timeWords(value: string): string {
  const p = parseTime(value);
  if (!p) return value;
  return p.kind === "rel" ? `${p.canon} ago` : dateWords(p.ms);
}

/** The long words for the editor: "7 days ago". */
export function longWords(p: Parsed): string {
  if (p.kind === "abs") return dateWords(p.ms);
  const n = Number(p.canon.slice(0, -1));
  const u = UNITS[p.canon.slice(-1)].one;
  return `${n} ${u}${n === 1 ? "" : "s"} ago`;
}
