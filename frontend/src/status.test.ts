import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  statusSpec,
  requestStatuses,
  registrationStatuses,
  grantStatuses,
  identityName,
  ageTone,
} from "./status.ts";

test("request mapper covers the backend's complete outcome vocabulary", () => {
  const server = readFileSync(
    new URL("../../internal/httpapi/operator.go", import.meta.url),
    "utf8",
  );
  const states = server
    .match(/"status":\s*\{([^}]+)\}/)![1]
    .match(/"[a-z]+"/g)!
    .map((s) => JSON.parse(s));
  assert.deepEqual(Object.keys(requestStatuses).sort(), states.sort());
  for (const state of states)
    for (const kind of ["access", "release"] as const) {
      const badge = statusSpec(state, kind);
      assert.ok(badge.icon && badge.tone && /^[A-Z]/.test(badge.label));
    }
  assert.equal(statusSpec("approved", "release").label, "Released");
  assert.equal(statusSpec("denied", "release").tone, "neutral");
});
test("registration, grant and authorization states all have semantic labels and icons", () => {
  for (const [kind, values] of [
    ["registration", Object.keys(registrationStatuses)],
    ["grant", Object.keys(grantStatuses)],
    ["authorization", ["allow", "deny"]],
  ] as const) {
    for (const value of values) {
      const badge = statusSpec(value, kind);
      assert.ok(badge.icon);
      assert.notEqual(badge.label, value);
    }
  }
  assert.equal(statusSpec("new_machine_state").label, "New machine state");
  assert.equal(statusSpec("constructor").tone, "neutral");
});
test("technical principals never become bare UUID display names", () => {
  const uuid = "11111111-2222-4333-8444-555555555555";
  assert.equal(identityName(uuid), "Agent identity");
  assert.equal(identityName(`token:${uuid}`), "Token identity");
  assert.equal(identityName("research-assistant"), "Research assistant");
  assert.equal(identityName("service.binder"), "Binder service");
  assert.equal(identityName("service.pr-checks"), "Pr checks service");
  assert.equal(identityName(`human:${uuid}`), "User 11111111");
  assert.equal(ageTone(1799), "neutral");
  assert.equal(ageTone(1800), "warning");
  assert.equal(ageTone(7200), "danger");
});
