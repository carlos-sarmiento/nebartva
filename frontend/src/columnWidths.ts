/**
 * Column widths an operator set by dragging a table header, kept per table in
 * localStorage so a resized column keeps its size across reloads.
 */
export type ColumnWidths = Record<string, number>;

const prefix = "nebartva.columnWidths.";

export function columnWidthsKey(table: string): string {
  return prefix + table;
}

/**
 * Parse stored widths, keeping only finite positive widths for columns the
 * table still has. Anything unreadable yields no overrides.
 */
export function parseColumnWidths(
  raw: string | null,
  columns: readonly string[],
): ColumnWidths {
  if (!raw) return {};
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return {};
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return {};
  const known = new Set(columns);
  const widths: ColumnWidths = {};
  for (const [key, width] of Object.entries(value)) {
    if (
      known.has(key) &&
      typeof width === "number" &&
      Number.isFinite(width) &&
      width > 0
    )
      widths[key] = Math.round(width);
  }
  return widths;
}

export function loadColumnWidths(
  table: string,
  columns: readonly string[],
): ColumnWidths {
  try {
    return parseColumnWidths(
      globalThis.localStorage?.getItem(columnWidthsKey(table)) ?? null,
      columns,
    );
  } catch {
    return {};
  }
}

export function saveColumnWidths(table: string, widths: ColumnWidths): void {
  try {
    const storage = globalThis.localStorage;
    if (!storage) return;
    if (Object.keys(widths).length)
      storage.setItem(columnWidthsKey(table), JSON.stringify(widths));
    else storage.removeItem(columnWidthsKey(table));
  } catch {
    // Storage can be full or disabled; the widths still apply for this visit.
  }
}
