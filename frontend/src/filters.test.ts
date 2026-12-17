import { test } from "node:test";
import assert from "node:assert/strict";
import type { PowerSearchFilter } from "@astryxdesign/core/PowerSearch";
import {
  bucket,
  callbackOrigin,
  revocationCallbackURL,
  validationCallbackURL,
  filterGrants,
  filterRegistry,
  historyParams,
  emptyWindow,
  sortGrants,
  sortInbox,
  optionLabel,
} from "./filters.ts";
import type { InboxRow } from "./filters.ts";
import { setNow } from "./search/time.ts";
import type { Grant, Request, ReleaseRequest, Service } from "./types.ts";
const now = Date.parse("2026-09-09T12:00:00Z");
setNow(() => now);
const base: Grant = {
  id: "1",
  agent_id: "agent",
  service_id: "service",
  scope: "agent",
  canonical_type: "read",
  standing: false,
  starts_at: "2026-09-08T12:30:00Z",
  expires_at: "2026-09-09T12:30:00Z",
};
const set = (
  field: string,
  operator: string,
  ...value: string[]
): PowerSearchFilter =>
  operator === "in" || operator === "out"
    ? { field, operator, value: { type: "enum_list", value } }
    : { field, operator, value: { type: "enum", value: value[0] } };
const time = (field: string, operator: string, value: string) =>
  ({
    field,
    operator,
    value: { type: "custom", value },
  }) as const;
const text = (value: string): PowerSearchFilter => ({
  field: "q",
  operator: "contains",
  value: { type: "string", value },
});
const count = (grants: Grant[], ...filters: PowerSearchFilter[]) =>
  filterGrants(grants, filters, now).length;
test("approved duration and time remaining filter independently and combine", () => {
  assert.equal(
    count([base], set("approved", "is", "day"), set("remaining", "is", "hour")),
    1,
  );
  assert.equal(count([base], set("approved", "is", "hour")), 0);
  assert.equal(count([base], set("approved", "in", "hour", "day")), 1);
  assert.equal(count([base], set("approved", "out", "hour", "day")), 0);
  assert.equal(count([base], set("service", "is", "another")), 0);
  assert.equal(count([base], set("service", "not", "another")), 1);
  assert.equal(count([base], set("agent", "is", "another")), 0);
});
test("standing is explicit and finite ranges exclude it", () => {
  const standing = { ...base, standing: true, expires_at: undefined };
  assert.equal(count([standing], set("remaining", "is", "standing")), 1);
  assert.equal(count([standing], set("approved", "is", "long")), 0);
  assert.equal(count([base], set("approved", "is", "standing")), 0);
});
test("expired grants disappear and duration buckets do not overlap", () => {
  assert.equal(
    count([{ ...base, expires_at: new Date(now).toISOString() }]),
    0,
  );
  assert.equal(bucket(3600, false), "hour");
  assert.equal(bucket(3601, false), "day");
  assert.equal(bucket(86400, false), "day");
  assert.equal(bucket(86401, false), "week");
  assert.equal(bucket(604801, false), "long");
});
test("last used measures idle time from last use, else approval", () => {
  const day = 86400000;
  const standing = {
    ...base,
    standing: true,
    expires_at: undefined,
    starts_at: new Date(now - 40 * day).toISOString(),
  };
  const usedRecently = {
    ...standing,
    last_used_at: new Date(now - 2 * day).toISOString(),
  };
  const usedLongAgo = {
    ...standing,
    last_used_at: new Date(now - 10 * day).toISOString(),
  };
  const freshUnused = {
    ...standing,
    starts_at: new Date(now - day).toISOString(),
  };
  const all = [standing, usedRecently, usedLongAgo, freshUnused];
  assert.deepEqual(filterGrants(all, [time("lastused", "before", "7d")], now), [
    standing,
    usedLongAgo,
  ]);
  assert.deepEqual(
    filterGrants(all, [time("lastused", "before", "30d")], now),
    [standing],
  );
  assert.deepEqual(filterGrants(all, [time("lastused", "after", "7d")], now), [
    usedRecently,
    freshUnused,
  ]);
});
test("text matches capability, display text and ID, and kinds match overrides", () => {
  const titled = {
    ...base,
    id: "grant-77",
    display: { title: "Read Docs", summary: "Knowledge" },
  };
  assert.equal(count([titled], text("docs")), 1);
  assert.equal(count([titled], text("knowledge"), text("read")), 1);
  assert.equal(count([titled], text("grant-77")), 1);
  assert.equal(count([titled], text("write")), 0);
  assert.equal(count([titled], set("grant", "is", "overridden")), 0);
  assert.equal(
    count([{ ...titled, overridden: true }], set("grant", "is", "overridden")),
    1,
  );
  assert.equal(count([titled], set("grant", "not", "overridden")), 1);
});
test("grant sorting uses last use, then approval, with stable ties", () => {
  const grant = (id: string, starts: string, used?: string): Grant => ({
    ...base,
    id,
    standing: true,
    expires_at: undefined,
    starts_at: starts,
    last_used_at: used,
  });
  const a = grant("a", "2026-01-01", "2026-08-01");
  const b = grant("b", "2026-07-01");
  const c = grant("c", "2026-01-01", "2026-09-01");
  const d = grant("d", "2026-01-01", "2026-08-01");
  const input = [c, d, a, b];
  const ids = (g: Grant[]) => g.map((x) => x.id).join("");
  const name = (id: string) => id;
  assert.equal(ids(sortGrants(input, "lastused", "ascending", name)), "badc");
  assert.equal(ids(sortGrants(input, "lastused", "descending", name)), "cadb");
  assert.deepEqual(input, [c, d, a, b], "input order is not mutated");
});
test("registry filters match text and kinds", () => {
  const service = (id: string, extra: Partial<Service> = {}): Service => ({
    id,
    display_name: id.toUpperCase(),
    revision: 1,
    callback_origin: `https://${id}.test`,
    validation_url: `https://${id}.test/.well-known/nebartva/validate`,
    revocation_url: `https://${id}.test/.well-known/nebartva/revocations`,
    revocation_backlog: 0,
    revocation_abandoned: 0,
    enabled: true,
    active_token_count: 1,
    callback_healthy: true,
    callback_last_checked_at: "2026-09-09T11:00:00Z",
    ...extra,
  });
  const items = [
    service("docs"),
    service("ssh", { enabled: false }),
    service("ha", { callback_healthy: false }),
    service("new", { callback_last_checked_at: undefined }),
  ];
  const ids = (f: PowerSearchFilter[]) =>
    filterRegistry(items, f)
      .map((i) => i.id)
      .join(",");
  assert.equal(ids([set("service", "is", "disabled")]), "ssh");
  assert.equal(ids([set("service", "in", "unhealthy", "unchecked")]), "ha,new");
  assert.equal(ids([set("service", "not", "enabled")]), "ssh");
  assert.equal(ids([text("ha.test")]), "ha");
  assert.equal(ids([text("DOC")]), "docs");
  assert.equal(ids([text("https://ssh.test")]), "ssh");
});
test("callback origins are normalized to their canonical form", () => {
  assert.equal(
    callbackOrigin("https://Viewer.Example.test"),
    "https://viewer.example.test",
  );
  assert.equal(
    callbackOrigin(" https://viewer.example.test/ "),
    "https://viewer.example.test",
  );
  assert.equal(
    callbackOrigin("https://viewer.example.test:443"),
    "https://viewer.example.test",
  );
  assert.equal(
    callbackOrigin("https://viewer.example.test:8443"),
    "https://viewer.example.test:8443",
  );
  for (const invalid of [
    "",
    "viewer.example.test",
    "http://viewer.example.test",
    "https://viewer.example.test/validate",
    "https://viewer.example.test/?x=1",
    "https://viewer.example.test/#x",
    "https://user:pw@viewer.example.test",
  ])
    assert.equal(callbackOrigin(invalid), null, invalid);
  assert.equal(
    validationCallbackURL("https://agents.example.test"),
    "https://agents.example.test/.well-known/nebartva/validate",
  );
  assert.equal(
    revocationCallbackURL("https://agents.example.test"),
    "https://agents.example.test/.well-known/nebartva/revocations",
  );
});
test("history filters become server parameters", () => {
  const params = historyParams(
    [
      set("agent", "in", "agent-a", "agent-b"),
      set("agent", "not", "agent-b"),
      set("decision", "is", "deny"),
      text("no_matching"),
      time("created", "after", "1d"),
      time("created", "after", "2d"),
      time("created", "before", "2026-09-09"),
    ],
    now,
  );
  assert.deepEqual(params.getAll("agent"), ["agent-a,agent-b"]);
  assert.deepEqual(params.getAll("agent_not"), ["agent-b"]);
  assert.deepEqual(params.getAll("decision"), ["deny"]);
  assert.deepEqual(params.getAll("q"), ["no_matching"]);
  // The tightest bound wins.
  assert.equal(params.get("from"), "2026-09-08T12:00:00.000Z");
  assert.equal(params.get("until"), new Date(2026, 8, 9).toISOString());
  assert.equal(emptyWindow(params), false);
  assert.equal(
    emptyWindow(
      historyParams(
        [time("created", "after", "1h"), time("created", "before", "2d")],
        now,
      ),
    ),
    true,
  );
});
const access = (
  id: string,
  created_at: string,
  extra: Partial<Request> = {},
): InboxRow => ({
  id,
  kind: "access",
  item: {
    id,
    agent_id: "agent",
    service_id: "svc",
    canonical_type: "read",
    purpose: "",
    options: [{ scope: "session", standing: false, ttl_seconds: 3600 }],
    decision_nonce: "",
    created_at,
    notification_state: "delivered",
    ...extra,
  },
});
const release = (id: string, created_at: string): InboxRow => ({
  id,
  kind: "release",
  item: {
    id,
    grant_id: "g",
    agent_id: "agent",
    service_id: "svc",
    requested_by: "agent",
    canonical_type: "read",
    decision_nonce: "",
    created_at,
  } satisfies ReleaseRequest,
});
test("inbox sorts by any column with a stable tiebreak", () => {
  const rows = [
    access("b", "2026-09-09T11:00:00Z", {
      agent_id: "zeta",
      expires_at: "2026-09-09T13:00:00Z",
    }),
    release("r", "2026-09-09T10:00:00Z"),
    access("a", "2026-09-09T12:00:00Z", {
      agent_id: "alpha",
      expires_at: "2026-09-09T12:30:00Z",
    }),
    access("c", "2026-09-09T09:00:00Z", { agent_id: "alpha" }),
  ];
  const ids = (sorted: InboxRow[]) => sorted.map((r) => r.item.id).join("");
  const name = (id: string) => id;
  assert.equal(ids(sortInbox(rows, "requested", "ascending", name)), "crba");
  assert.equal(ids(sortInbox(rows, "requested", "descending", name)), "abrc");
  // Ties fall back to the oldest request first in either direction.
  assert.equal(ids(sortInbox(rows, "agent", "ascending", name)), "rcab");
  assert.equal(ids(sortInbox(rows, "agent", "descending", name)), "bcar");
  // Requests without a deadline and releases sort after any deadline.
  assert.equal(ids(sortInbox(rows, "expires", "ascending", name)), "abcr");
  assert.equal(ids(sortInbox(rows, "kind", "descending", name)), "rcba");
  assert.equal(ids(rows), "brac", "input order is not mutated");
});
test("option labels name the duration and scope", () => {
  assert.equal(
    optionLabel({ scope: "session", standing: false, ttl_seconds: 3600 }),
    "1 hr · session",
  );
  assert.equal(
    optionLabel({ scope: "agent", standing: true }),
    "Standing · agent",
  );
});
