import { test } from "node:test";
import assert from "node:assert/strict";
import {
  columnWidthsKey,
  loadColumnWidths,
  parseColumnWidths,
  saveColumnWidths,
} from "./columnWidths.ts";

test("stored widths keep only known columns with usable widths", () => {
  assert.deepEqual(
    parseColumnWidths(
      JSON.stringify({
        agent: 96.6,
        purpose: 400,
        gone: 120,
        bad: "x",
        zero: 0,
      }),
      ["agent", "purpose", "bad", "zero"],
    ),
    { agent: 97, purpose: 400 },
  );
});

test("unreadable stored widths mean no overrides", () => {
  for (const raw of [null, "", "{", "[1,2]", "null", "7"])
    assert.deepEqual(parseColumnWidths(raw, ["agent"]), {});
});

test("widths round-trip per table and clearing removes them", () => {
  const items = new Map<string, string>();
  const storage = {
    getItem: (k: string) => items.get(k) ?? null,
    setItem: (k: string, v: string) => void items.set(k, v),
    removeItem: (k: string) => void items.delete(k),
  };
  Object.defineProperty(globalThis, "localStorage", {
    value: storage,
    configurable: true,
  });
  try {
    saveColumnWidths("request history", { agent: 90 });
    assert.deepEqual(loadColumnWidths("request history", ["agent"]), {
      agent: 90,
    });
    assert.deepEqual(loadColumnWidths("approval inbox", ["agent"]), {});
    saveColumnWidths("request history", {});
    assert.equal(items.has(columnWidthsKey("request history")), false);
  } finally {
    delete (globalThis as { localStorage?: unknown }).localStorage;
  }
});
