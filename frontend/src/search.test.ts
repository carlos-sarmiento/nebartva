import { test } from "node:test";
import assert from "node:assert/strict";
import { parseTime, timeAt, timeWords, setNow } from "./search/time.ts";
import { passes } from "./search/match.ts";

test("typed times canonicalize, reject invalid calendars and resolve relative windows", () => {
  setNow(() => Date.parse("2026-11-05T12:00:00Z"));
  for (const [input, canon] of [
    ["23 days ago", "23d"],
    ["7 h", "7h"],
    ["9 minutes", "9m"],
    ["2w", "2w"],
  ])
    assert.equal(parseTime(input)?.canon, canon);
  for (const input of [
    "0d",
    "-2h",
    "soon",
    "2026-02-30",
    "2026-13-01",
    "0099-01-01",
  ])
    assert.equal(parseTime(input), null, input);
  assert.equal(timeAt(parseTime("1h")), Date.parse("2026-11-05T11:00:00Z"));
  assert.equal(timeWords("7d"), "7d ago");
});
test("reference selections compare ids while preserving readable labels", () => {
  const token = {
    field: "service",
    operator: "in",
    value: {
      type: "entity_list",
      value: [{ id: "documents", label: "Document service" }],
    },
  } as const;
  assert.equal(passes("set", token, "documents"), true);
  assert.equal(passes("set", token, "archive"), false);
  assert.equal(passes("set", { ...token, operator: "out" }, "archive"), true);
});
