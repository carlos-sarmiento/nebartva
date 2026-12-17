import { test, expect } from "@playwright/test";
import { mockAPI, snapshot, requests } from "./fixtures";

// A resizable column's header also holds its resize handle, whose label joins
// the header's accessible name.
const header = (name: string) =>
  new RegExp(`^${name}( Resize column ${name})?$`);

const tabs = [
  "inbox",
  "requests",
  "grants",
  "authorizations",
  "services",
  "identities",
];
test.beforeEach(async ({ page }) => {
  await mockAPI(page);
});

test("desktop screens have sortable tables and neutral, readable status pills", async ({
  page,
}, info) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  for (const tab of tabs) {
    await page.goto(`#${tab}`);
    await expect(page.getByRole("table").first()).toBeVisible();
    await expect(
      page.getByRole("main").getByRole("heading", { level: 1 }),
    ).toHaveCount(1);
    await expect(
      page.getByRole("heading", { name: "Access management", exact: true }),
    ).toHaveCount(tab === "inbox" ? 1 : 0);
    await expect(
      page.getByRole("link", { name: "View active grants", exact: true }),
    ).toHaveCount(tab === "inbox" ? 1 : 0);
    await expect(
      page.getByText("Service attention needed", { exact: true }),
    ).toHaveCount(tab === "inbox" ? 1 : 0);
    await expect(page.locator(".astryx-avatar")).toHaveCount(0);
    await expect(page.locator('nav a[aria-current="page"]').first()).toHaveCSS(
      "box-shadow",
      "none",
    );
    for (const table of await page.getByRole("table").all()) {
      await expect(table.locator("th[aria-sort]")).toHaveCount(1);
      const first = table
        .getByRole("columnheader")
        .filter({ has: page.getByRole("button") })
        .first();
      const initial = await first.getAttribute("aria-sort");
      const before = initial === "ascending" ? "descending" : "ascending";
      await first.getByRole("button").click();
      await expect(first).toHaveAttribute("aria-sort", before);
      await first.getByRole("button").click();
      await expect(first).toHaveAttribute(
        "aria-sort",
        before === "ascending" ? "descending" : "ascending",
      );
    }
    await expect(
      page.locator('[data-astryx-theme="operator"]').first(),
    ).toHaveCSS("color-scheme", /light/);
    await page.screenshot({
      path: info.outputPath(`${tab}-desktop.png`),
      fullPage: true,
    });
    const contrast = await page
      .locator('.astryx-badge[data-variant="solid"]')
      .evaluateAll((elements) => {
        const luminance = (rgb: string) =>
          rgb
            .match(/[\d.]+/g)!
            .slice(0, 3)
            .map(Number)
            .map((n) => {
              const v = n / 255;
              return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
            })
            .reduce((s, n, i) => s + n * [0.2126, 0.7152, 0.0722][i], 0);
        return elements.map((el) => {
          const css = getComputedStyle(el);
          const a = luminance(css.color),
            b = luminance(css.backgroundColor);
          return {
            label: el.textContent,
            ratio: (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05),
          };
        });
      });
    expect(contrast.length).toBeGreaterThan(0);
    for (const pill of contrast)
      expect(pill.ratio, pill.label!).toBeGreaterThanOrEqual(4.5);
  }
  expect(errors).toEqual([]);
});

test("registry sorting reorders rows and history sorting goes to the server", async ({
  page,
}) => {
  await page.goto("#services");
  const table = page.getByRole("table", { name: "services", exact: true });
  await expect(table.getByRole("row").nth(1)).toContainText("Archive service");
  await table
    .getByRole("columnheader", { name: header("SERVICE") })
    .getByRole("button")
    .click();
  await expect(table.getByRole("row").nth(1)).toContainText("Document service");
  for (const [tab, column, key] of [
    ["requests", "OUTCOME", "status"],
    ["authorizations", "DECISION", "decision"],
  ]) {
    await page.goto(`#${tab}`);
    const sent = page.waitForRequest((r) => {
      const u = new URL(r.url());
      return u.pathname.endsWith(tab) && u.searchParams.get("sort") === key;
    });
    await page
      .getByRole("columnheader", { name: header(column) })
      .getByRole("button")
      .click();
    const request = await sent;
    expect(new URL(request.url()).searchParams.get("cursor")).toBeNull();
    expect(new URL(request.url()).searchParams.get("direction")).toBe("asc");
  }
});

test("dragged column widths stick across reloads and can be reset", async ({
  page,
}) => {
  await page.goto("#requests");
  const table = page.getByRole("table", {
    name: "request history",
    exact: true,
  });
  const agent = table.getByRole("columnheader", { name: header("AGENT") });
  await expect(agent).toBeVisible();
  const before = (await agent.boundingBox())!.width;
  const handle = table.getByRole("separator", { name: "Resize column AGENT" });
  const box = (await handle.boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width / 2 - 50, box.y + box.height / 2, {
    steps: 5,
  });
  await page.mouse.up();
  await expect
    .poll(async () => (await agent.boundingBox())!.width)
    .toBeLessThan(before - 30);
  const resized = (await agent.boundingBox())!.width;
  await page.reload();
  await expect
    .poll(async () => (await agent.boundingBox())!.width)
    .toBeCloseTo(resized, 0);
  await page.getByRole("button", { name: "Reset column widths" }).click();
  await expect
    .poll(async () => (await agent.boundingBox())!.width)
    .toBeCloseTo(before, 0);
  await expect(
    page.getByRole("button", { name: "Reset column widths" }),
  ).toHaveCount(0);
  // The last column takes the remaining width, so it offers no handle; the
  // column before it still resizes.
  await expect(
    table.getByRole("separator", { name: "Resize column DECIDED" }),
  ).toHaveCount(0);
  const outcome = table.getByRole("columnheader", { name: header("OUTCOME") });
  const outcomeBefore = (await outcome.boundingBox())!.width;
  const edge = (await table
    .getByRole("separator", { name: "Resize column OUTCOME" })
    .boundingBox())!;
  await page.mouse.move(edge.x + edge.width / 2, edge.y + edge.height / 2);
  await page.mouse.down();
  await page.mouse.move(
    edge.x + edge.width / 2 + 40,
    edge.y + edge.height / 2,
    {
      steps: 5,
    },
  );
  await page.mouse.up();
  await expect
    .poll(async () => (await outcome.boundingBox())!.width)
    .toBeGreaterThan(outcomeBefore + 25);
});

test("search supports keyboard commit/removal, readable references, URL restore and highlighting", async ({
  page,
}) => {
  await page.goto("#grants");
  const input = page.getByRole("combobox", {
    name: "Search and filter active grants",
  });
  await input.fill("financial");
  await input.press("Enter");
  await expect(page).toHaveURL(/q=financial/);
  await expect(page.locator('[data-type="match"]').first()).toHaveText(
    "financial",
  );
  await page.reload();
  await expect(page.locator('[data-type="match"]').first()).toBeVisible();
  await page
    .getByRole("combobox", { name: "Search and filter active grants" })
    .press("Backspace");
  await expect(page).toHaveURL(/#grants$/);
  await page.goto("#grants?service=documents");
  await expect(
    page.getByRole("button", {
      name: "Service: is Document service",
      exact: true,
    }),
  ).toBeVisible();
  await page.goto("#grants?q=unfindable");
  await expect(
    page.getByText("No grants match these filters", { exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await page
    .getByRole("button", { name: "Clear all filters", exact: true })
    .click();
  await expect(page.getByRole("table")).toBeVisible();
  await page.goto("#grants?lastused.after=soon&colour=red");
  await expect(
    page
      .getByRole("region", { name: "Active grants", exact: true })
      .getByText(/Ignored from the address:/),
  ).toBeVisible();
});

test("typed time editor rejects invalid values and applies on Enter", async ({
  page,
}) => {
  await page.goto("#grants?lastused.after=7d");
  await page.getByRole("button", { name: /^Last used: after / }).click();
  const time = page.getByRole("textbox", { name: "Time", exact: true });
  await time.fill("soon");
  await time.press("Enter");
  await expect(
    page.getByRole("dialog").getByText(/Type a number with/),
  ).toBeVisible();
  await expect(page).toHaveURL(/lastused.after=7d/);
  await time.fill("23d");
  await time.press("Enter");
  await expect(page).toHaveURL(/lastused.after=23d/);
  await page.getByRole("button", { name: /^Last used: after / }).click();
  await page.keyboard.press("Escape");
  await expect(
    page.getByRole("combobox", { name: "Search and filter active grants" }),
  ).toBeFocused();
});

test("registration and confirmation dialogs restore focus while finite decisions remain immediate", async ({
  page,
}) => {
  const changes = await mockAPI(page);
  await page.goto("#services");
  const add = page.getByRole("button", { name: "Add service", exact: true });
  await add.click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(add).toBeFocused();
  await page.goto("#grants");
  const revoke = page
    .getByRole("button", { name: /^Revoke Read quarterly/ })
    .first();
  await revoke.click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(revoke).toBeFocused();
  await page.goto("#inbox");
  await page.getByRole("button", { name: /^Deny Read quarterly/ }).click();
  await expect
    .poll(() => changes.filter((c) => c.path.endsWith("/decisions")).length)
    .toBe(1);
  await expect(page.getByRole("dialog")).not.toBeVisible();
  await page.getByRole("button", { name: /^Approve Read quarterly/ }).click();
  await expect
    .poll(() => changes.filter((c) => c.path.endsWith("/decisions")).length)
    .toBe(2);
  await expect(page.getByRole("dialog")).not.toBeVisible();
  await page.getByRole("button", { name: /Other approval options/ }).click();
  await page.getByRole("menuitem", { name: /Standing/ }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  expect(changes[0].body.approve).toBe(false);
  expect(changes[1].body.approve).toBe(true);
});

test("service editor takes one callback origin and shows the derived callbacks read-only", async ({
  page,
}) => {
  const changes = await mockAPI(page);
  await page.goto("#services");
  await expect(
    page.getByText("https://documents.example").first(),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Edit Document service", exact: true })
    .click();
  const dialog = page.getByRole("dialog");
  const origin = dialog.getByRole("textbox", { name: /^Callback origin/ });
  const validation = dialog.getByRole("textbox", {
    name: /^Validation callback$/,
  });
  const revocation = dialog.getByRole("textbox", {
    name: /^Revocation callback$/,
  });
  await expect(origin).toHaveValue("https://documents.example");
  await expect(validation).toHaveValue(
    "https://documents.example/.well-known/nebartva/validate",
  );
  await expect(revocation).toHaveValue(
    "https://documents.example/.well-known/nebartva/revocations",
  );
  await expect(validation).not.toBeEditable();
  await expect(revocation).not.toBeEditable();
  await origin.fill("https://tickets.example/nebartva/validate");
  await expect(validation).toHaveValue("");
  await dialog
    .getByRole("button", { name: "Save registration", exact: true })
    .click();
  await expect(dialog).toContainText("HTTPS origin only");
  expect(changes).toHaveLength(0);
  await origin.fill("https://Tickets.Example:8443/");
  await expect(revocation).toHaveValue(
    "https://tickets.example:8443/.well-known/nebartva/revocations",
  );
  const exposeSessionID = dialog.getByRole("checkbox", {
    name: /^Expose raw session ID/,
  });
  await expect(exposeSessionID).not.toBeChecked();
  await exposeSessionID.check();
  await dialog
    .getByRole("button", { name: "Save registration", exact: true })
    .click();
  await expect.poll(() => changes.length).toBe(1);
  expect(changes[0].path).toMatch(/registrations\/service$/);
  expect(changes[0].body.callback_origin).toBe("https://tickets.example:8443");
  expect(changes[0].body.expose_session_id).toBe(true);
  expect(changes[0].body.expose_principal_on_denial).toBe(false);
  expect(changes[0].body.list_agents).toBe(false);
  expect(changes[0].body).not.toHaveProperty("validation_url");
  expect(changes[0].body).not.toHaveProperty("revocation_url");
});

for (const width of [1440, 390]) {
  test(`service deletion confirms, reports blockers and removes the registration at ${width}px`, async ({
    page,
  }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.setViewportSize({ width, height: 900 });
    let deleted = false;
    let blocked = true;
    const calls: Record<string, unknown>[] = [];
    await page.route("**/operator/api/snapshot", (route) =>
      route.fulfill({
        json: {
          ...snapshot,
          snapshot: {
            ...snapshot.snapshot,
            services: snapshot.snapshot.services.filter(
              (s) => !deleted || s.id !== "archive",
            ),
          },
        },
      }),
    );
    await page.route("**/operator/api/service-delete", (route) => {
      calls.push(route.request().postDataJSON());
      if (blocked)
        return route.fulfill({
          status: 409,
          json: { error: { code: "service_has_active_grants" } },
        });
      deleted = true;
      return route.fulfill({ json: { deleted: true } });
    });
    await page.goto("#services");
    const openDelete = async () => {
      if (width === 390) {
        await page
          .getByRole("button", {
            name: "Actions for Archive service",
            exact: true,
          })
          .click();
        await page
          .getByRole("menuitem", { name: "Delete", exact: true })
          .click();
      } else {
        await expect(
          page.getByRole("button", {
            name: "Delete Document service",
            exact: true,
          }),
        ).toHaveCount(0);
        await page
          .getByRole("button", { name: "Delete Archive service", exact: true })
          .click();
      }
    };
    await openDelete();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("This cannot be undone.");
    await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(dialog).not.toBeVisible();
    if (width === 390) {
      await expect(
        page.getByRole("button", {
          name: "Actions for Archive service",
          exact: true,
        }),
      ).toBeFocused();
    }
    expect(calls).toHaveLength(0);
    await openDelete();
    await dialog
      .getByRole("button", { name: "Delete service", exact: true })
      .click();
    await expect(
      page
        .getByText(
          "This service still has active grants. Revoke them before deleting it.",
          { exact: true },
        )
        .first(),
    ).toBeVisible();
    await expect(dialog).toBeVisible();
    expect(deleted).toBe(false);
    blocked = false;
    await dialog
      .getByRole("button", { name: "Delete service", exact: true })
      .click();
    await expect(dialog).not.toBeVisible();
    await expect(
      page.getByText("Archive service", { exact: true }),
    ).toHaveCount(0);
    expect(calls).toEqual([
      { service_id: "archive", expected_revision: 1 },
      { service_id: "archive", expected_revision: 1 },
    ]);
  });
}

test("history failure offers retry and retains prior rows during a new search", async ({
  page,
}) => {
  await page.route("**/operator/api/requests?*", (r) =>
    r.fulfill({ status: 500, json: { error: { code: "unavailable" } } }),
  );
  await page.goto("#requests");
  await expect(
    page.getByText("Request history is unavailable", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("No requests match these filters", { exact: true }),
  ).not.toBeVisible();
  await page.unroute("**/operator/api/requests?*");
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("table")).toBeVisible();
  let release: (() => void) | undefined;
  await page.route("**/operator/api/requests?*", async (route) => {
    await new Promise<void>((r) => {
      release = r;
    });
    await route.fulfill({ json: { items: requests } });
  });
  await page
    .getByRole("combobox", { name: "Search and filter request history" })
    .fill("financial");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("table")).toBeVisible();
  await expect(page.getByText("Searching…", { exact: true })).toBeVisible();
  await expect.poll(() => !!release).toBe(true);
  release!();
});

test("phone screens stack records, keep actions accessible and fit five long tokens", async ({
  page,
}, info) => {
  await page.setViewportSize({ width: 390, height: 844 });
  for (const tab of tabs) {
    await page.goto(`#${tab}`);
    await expect(
      page.getByRole("heading", {
        name:
          tab === "identities"
            ? "Registered Agents"
            : tab === "inbox"
              ? "Approval inbox"
              : tab === "services"
                ? "Services"
                : tab === "grants"
                  ? "Active grants"
                  : tab === "requests"
                    ? "Recent requests"
                    : "Recent authorizations",
        exact: true,
      }),
    ).toBeVisible();
    await expect(page.getByRole("table")).toHaveCount(0);
    await expect(
      page.getByRole("heading", { name: "Access management", exact: true }),
    ).toHaveCount(tab === "inbox" ? 1 : 0);
    await expect(
      page.getByText("Workspace summary", { exact: true }),
    ).toHaveCount(tab === "inbox" ? 1 : 0);
    await expect(page.locator(".astryx-avatar")).toHaveCount(0);
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBe(390);
    await page.screenshot({
      path: info.outputPath(`${tab}-phone.png`),
      fullPage: true,
    });
  }
  await page.goto("#grants");
  await page
    .getByRole("button", { name: /Actions for/ })
    .first()
    .click();
  await expect(
    page.getByRole("menuitem", { name: "Revoke", exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await page.goto(
    "#grants?q=financial&q=quarterly%20financial%20documents&q=finance%20reports%20folder&service=documents&lastused.after=23d",
  );
  await expect(
    page.getByRole("button", { name: /^Last used: after / }),
  ).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    390,
  );
  await page.screenshot({
    path: info.outputPath("five-tokens-phone.png"),
    fullPage: true,
  });
});

test("empty workspace shows one empty state and healthy summary", async ({
  page,
}) => {
  await page.route("**/operator/api/snapshot", (r) =>
    r.fulfill({
      json: {
        ...snapshot,
        snapshot: {
          ...snapshot.snapshot,
          pending_requests: [],
          pending_releases: [],
          active_grants: [],
          services: [],
          agents: [],
          principal_issuers: [],
          issuer_principals: [],
        },
      },
    }),
  );
  await page.goto("#inbox");
  await expect(
    page.getByText("You’re all caught up", { exact: true }),
  ).toHaveCount(1);
  await expect(
    page.getByText("No approvals waiting · services healthy", { exact: true }),
  ).toBeVisible();
});

test("console names the gateway-verified operator and attributes decisions by principal", async ({
  page,
}) => {
  await page.goto("#requests");
  await expect(
    page.getByRole("banner").getByText("· Carlos Sarmiento", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("Carlos Sarmiento", { exact: true }).first(),
  ).toBeVisible();
  await expect(page.getByText("Human identity", { exact: true })).toHaveCount(
    0,
  );
});

test("a human outside the allowed groups sees why access was refused", async ({
  page,
}) => {
  await page.route("**/operator/api/snapshot", (r) =>
    r.fulfill({
      status: 403,
      json: { error: { code: "group_not_allowed" } },
    }),
  );
  await page.goto("#inbox");
  await expect(
    page.getByText(
      "This account is not in a group allowed to use the Nebartva operator console.",
      { exact: true },
    ),
  ).toBeVisible();
});

test("approval readers are added, rotated and disabled, and each credential is shown once", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  const readers = [
    {
      id: "wallboard",
      description: "",
      enabled: true,
      created_at: new Date(Date.now() - 86400000).toISOString(),
      updated_at: new Date(Date.now() - 86400000).toISOString(),
      token_rotated_at: new Date(Date.now() - 86400000).toISOString(),
      last_read_at: new Date(Date.now() - 20000).toISOString(),
    },
  ];
  const calls: { path: string; body: Record<string, unknown> }[] = [];
  await page.route("**/operator/api/approval-readers", (route) =>
    route.fulfill({ json: { readers } }),
  );
  await page.route("**/operator/api/approval-readers/*", (route) => {
    const path = new URL(route.request().url()).pathname.split("/").pop()!;
    const body = route.request().postDataJSON();
    calls.push({ path, body });
    const now = new Date().toISOString();
    if (path === "create") {
      if (body.reader_id === "wallboard")
        return route.fulfill({
          status: 409,
          json: { error: { code: "approval_reader_exists" } },
        });
      readers.push({
        id: body.reader_id,
        description: body.description,
        enabled: true,
        created_at: now,
        updated_at: now,
        token_rotated_at: now,
        last_read_at: undefined as unknown as string,
      });
      return route.fulfill({
        json: { reader_id: body.reader_id, token: "N".repeat(64) },
      });
    }
    if (path === "rotate")
      return route.fulfill({
        json: { reader_id: body.reader_id, token: "R".repeat(64) },
      });
    if (path === "describe") {
      readers.find((r) => r.id === body.reader_id)!.description =
        body.description;
      return route.fulfill({ json: { updated: true } });
    }
    if (path === "state") {
      readers.find((r) => r.id === body.reader_id)!.enabled = body.enabled;
      return route.fulfill({ json: { updated: true } });
    }
    return route.fulfill({ json: { updated: true } });
  });
  await page.goto("#readers");
  await expect(
    page.getByRole("heading", { name: "Approval readers", level: 1 }),
  ).toBeVisible();
  await expect(page.getByText("wallboard", { exact: true })).toBeVisible();

  // A taken ID keeps the form open with a readable refusal.
  await page.getByRole("button", { name: "Add reader", exact: true }).click();
  let dialog = page.getByRole("dialog");
  await dialog.getByLabel("Reader ID").fill("Bad ID");
  await dialog.getByRole("button", { name: "Add reader", exact: true }).click();
  await expect(dialog).toContainText("lowercase letters");
  expect(calls).toHaveLength(0);
  await dialog.getByLabel("Reader ID").fill("wallboard");
  await dialog.getByRole("button", { name: "Add reader", exact: true }).click();
  await expect(dialog).toContainText("A reader with this ID already exists.");
  await dialog.getByLabel("Reader ID").fill("wall-panel");
  await dialog.getByLabel("Description").fill("  Front desk panel  ");
  await dialog.getByRole("button", { name: "Add reader", exact: true }).click();
  dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Credential for wall-panel");
  await expect(dialog).toContainText("N".repeat(64));
  await dialog
    .getByRole("button", { name: "I saved the credential", exact: true })
    .click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("N".repeat(64))).toHaveCount(0);
  await expect(page.getByText("wall-panel", { exact: true })).toBeVisible();

  await expect(
    page.getByText("Front desk panel", { exact: true }),
  ).toBeVisible();

  // Editing changes only the description; the ID is read-only.
  await page
    .getByRole("button", { name: "Edit wallboard", exact: true })
    .click();
  dialog = page.getByRole("dialog");
  await expect(dialog.getByLabel("Reader ID")).toHaveAttribute("readonly", "");
  await dialog.getByLabel("Description").fill("Status dashboard in the office");
  await dialog
    .getByRole("button", { name: "Save reader", exact: true })
    .click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(
    page.getByText("Status dashboard in the office", { exact: true }),
  ).toBeVisible();

  // Rotation is confirmed first, then reveals the new credential once.
  await page
    .getByRole("button", { name: "Rotate credential wallboard", exact: true })
    .click();
  dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("stops working immediately");
  await dialog
    .getByRole("button", { name: "Rotate credential", exact: true })
    .click();
  await expect(page.getByRole("dialog")).toContainText("R".repeat(64));
  await expect(page.getByRole("dialog")).toContainText(
    "The previous credential no longer works.",
  );
  await page
    .getByRole("button", { name: "I saved the credential", exact: true })
    .click();

  // Delete is offered only once a reader is disabled.
  await expect(
    page.getByRole("button", { name: "Delete wallboard", exact: true }),
  ).toHaveCount(0);
  await page
    .getByRole("button", { name: "Disable wallboard", exact: true })
    .click();
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Disable reader", exact: true })
    .click();
  await expect(
    page.getByRole("button", { name: "Delete wallboard", exact: true }),
  ).toBeVisible();
  expect(calls.map((c) => [c.path, c.body])).toEqual([
    ["create", { reader_id: "wallboard", description: "" }],
    ["create", { reader_id: "wall-panel", description: "Front desk panel" }],
    [
      "describe",
      { reader_id: "wallboard", description: "Status dashboard in the office" },
    ],
    ["rotate", { reader_id: "wallboard" }],
    ["state", { reader_id: "wallboard", enabled: false }],
  ]);
});

test("trust and limits edits the policy with the revision it was read at", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  const key = "A".repeat(43);
  const view = {
    revision: 4,
    request_attestation_configured: true,
    ikat_configured: true,
    policy: {
      request_signers: [
        {
          id: "host-signer",
          enabled: true,
          allow_relay: false,
          public_keys: [key],
          allowed_agents: [],
          allowed_runtimes: ["agent-runtime"],
        },
      ],
      principal_issuers: [
        {
          id: "ilekun",
          enabled: true,
          public_keys: [key],
          agent_id_prefix: "ilekun.",
          runtime_id: "ilekun",
        },
      ],
      ikat_approver_user_ids: ["approver-1"],
      audit_excluded_event_services: [],
      reject_agent_scope_checks: false,
      requests: {
        lifetime_seconds: 86400,
        maximum_purpose_bytes: 1000,
        maximum_payload_bytes: 16384,
        maximum_payload_depth: 16,
        maximum_approval_options: 8,
        validation_timeout_seconds: 30,
      },
    },
  };
  const saved: Record<string, unknown>[] = [];
  let refuse = true;
  await page.route("**/operator/api/policy", (route) => {
    if (route.request().method() === "GET")
      return route.fulfill({ json: view });
    const body = route.request().postDataJSON();
    saved.push(body);
    if (refuse) {
      refuse = false;
      return route.fulfill({
        status: 409,
        json: {
          error: {
            code: "policy_invalid",
            message:
              'request signer "new-signer" has an invalid public key (ML-DSA-65, or deprecated Ed25519)',
          },
        },
      });
    }
    view.policy = body.policy;
    view.revision += 1;
    return route.fulfill({ json: { revision: view.revision } });
  });
  await page.goto("#policy");
  await expect(
    page.getByRole("heading", { name: "Trust and limits", level: 1 }),
  ).toBeVisible();
  await expect(page.getByText("host-signer", { exact: true })).toBeVisible();

  // The validator's reason reaches the dialog and the form stays open.
  await page.getByRole("button", { name: "Add signer", exact: true }).click();
  let dialog = page.getByRole("dialog");
  await dialog.getByLabel("Signer ID").fill("new-signer");
  await dialog.getByLabel("Public keys").fill("not-a-key");
  await dialog.getByLabel("Allowed runtimes").fill("ilekun");
  await dialog.getByRole("button", { name: "Add signer", exact: true }).click();
  await expect(dialog).toContainText(
    'Not saved: request signer "new-signer" has an invalid public key (ML-DSA-65, or deprecated Ed25519)',
  );
  await dialog.getByLabel("Public keys").fill(key);
  await dialog.getByRole("button", { name: "Add signer", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("new-signer", { exact: true })).toBeVisible();

  // Disabling an issuer is confirmed first.
  await page
    .getByRole("button", { name: "Disable ilekun", exact: true })
    .click();
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Disable issuer", exact: true })
    .click();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await page
    .getByRole("checkbox", { name: "Refuse agent-scope authorization checks" })
    .check();
  await page
    .getByRole("button", { name: "Save approvals and audit", exact: true })
    .click();
  await expect(
    page.getByRole("checkbox", {
      name: "Refuse agent-scope authorization checks",
    }),
  ).toBeChecked();

  expect(saved.map((s) => s.expected_revision)).toEqual([4, 4, 5, 6]);
  const last = saved.at(-1)!.policy as typeof view.policy;
  expect(last.request_signers.map((s) => s.id)).toEqual([
    "host-signer",
    "new-signer",
  ]);
  expect(last.request_signers[1].allowed_runtimes).toEqual(["ilekun"]);
  expect(last.principal_issuers[0].enabled).toBe(false);
  expect(last.reject_agent_scope_checks).toBe(true);
  expect(last.requests.lifetime_seconds).toBe(86400);
});
