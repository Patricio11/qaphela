import type http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { createPathsApp, PATHS_USERS } from "../fixtures/paths-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, impact on the finding page, through the real interface, with the worker and Docker running.
 * The app of the attack paths (tests/fixtures/paths-app.mjs): a notice board hands out the identifier of
 * a locker, a shelf leads to a key and the key to the locker. A person labels the lockers as personal
 * data. Each finding then has to say whether it is at that route, leads to it, or reaches nothing, and
 * no severity may move.
 */

const PROJECT = "E2E Phase 5 impact";
const TARGET = "Quay labelled";
const PORT = 4461;
const app: http.Server = createPathsApp(PORT);

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => app.listen(PORT, "127.0.0.1", resolve));
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  app.closeAllConnections();
  app.close();
});

async function addIdentity(page: Page, name: keyof typeof PATHS_USERS) {
  const user = PATHS_USERS[name];
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: "How it signs in" }).click();
  await page.getByRole("option", { name: "JSON sign-in" }).click();
  const fields = { Label: name, "Role (optional)": "customer", "Sign-in address": "/api/login", "Username field": "email", "Password field": "password", "Username or email": name, Password: user.password, "Signed-in check": "/me", "Private text (optional)": user.note };
  for (const [label, value] of Object.entries(fields)) await dialog.getByLabel(label, { exact: true }).fill(value);
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();
}

interface Row extends Record<string, unknown> {
  id: string;
  rule: string;
  path: string;
  severity: string;
}
const where = (url: string) => new URL(url).pathname.replace(/[0-9a-f-]{36}|(?<=\/)\d+$/g, "{id}");
let scanId = "";
let targetId = "";
const findings = async () =>
  (await query<{ id: string; rule: string; url: string; severity: string }>("select distinct f.id, o.rule_id as rule, f.location->>'value' as url, f.severity from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access'", [scanId])).map(
    (row): Row => ({ id: row.id, rule: row.rule, path: where(row.url), severity: row.severity }),
  );
const one = async (rule: string, path: string) => {
  const row = (await findings()).find((each) => each.rule === rule && each.path === path);
  expect(row, `${rule} ${path}`).toBeDefined();
  return row!;
};
const region = (page: Page, name: string) => page.getByRole("region", { name });

test("a scan of the app, and a finding page that says how it was found, abused, seen again and checked", async ({ page, context }) => {
  test.setTimeout(35 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: TARGET, baseUrl: `http://localhost:${PORT}`, profile: "Standard" });
  await page.getByRole("link", { name: TARGET, exact: true }).click();
  await expect(page.getByRole("heading", { name: TARGET, level: 1 })).toBeVisible();
  for (const user of ["alice", "bob"] as const) await addIdentity(page, user);
  targetId = new URL(page.url()).pathname.split("/").at(-1)!;

  scanId = await startScan(page, TARGET);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  expect(leftovers()).toBe("");

  // The locker that opened for another account, before anybody labelled anything.
  const locker = await one("access:object", "/lockers/{id}");
  await page.goto(`/findings/${locker.id}`);
  const found = region(page, "How it was found");
  await expect(found).toContainText("Qaphela's own access check asked for the same address as each identity and as a visitor, and compared who was answered with what.");
  await expect(found).toContainText(/It was seen signed in as (alice|bob|alice, bob), and not as a visitor\./);
  await expect(found).toContainText("A second method found it again, so it is verified.");

  const abused = region(page, "How it could be abused");
  await expect(abused).toContainText("Somebody reaches what belongs to another account, or what only a higher role should reach.");
  await expect(abused).toContainText(/An attacker needs such an account first, or another way in\./);
  await expect(abused).toContainText("Qaphela does not guess what it is worth on this target.");

  await expect(region(page, "What it reaches on this target")).toContainText("Nobody has said yet what matters on this target.");

  // A request that reads, with no credential in the command.
  const again = region(page, "How to reproduce it safely");
  await expect(again).toContainText(new RegExp(`curl -i -s 'http://localhost:${PORT}/lockers/[0-9a-f-]{36}'`));
  await expect(again).toContainText(/It was seen signed in as (alice|bob)\. The command holds no credential/);
  const shown = (await again.textContent()) ?? "";
  for (const user of Object.values(PATHS_USERS)) expect(shown.includes(user.password)).toBe(false);
  expect(shown).not.toMatch(/cookie|authorization|bearer/i);

  const check = region(page, "How to check the fix");
  // Since the second part of the retest, a finding that was seen signed in is retested signed in.
  await expect(check).toContainText("After the fix, press \"Test this finding again\". It runs the step access that reported it, signed in as alice, bob, and says whether the finding was seen again.");
  await expect(check).toContainText("A retest that does not see it says so only for what it asked.");
  await expect(check).toContainText("Qaphela changes no status by itself");
});

test("a person labels the lockers, and each finding says whether it is there, leads there, or reaches nothing", async ({ page }) => {
  test.setTimeout(120_000);
  // Run alone, it takes the scan that the first test left.
  if (!scanId) {
    const [last] = await query<{ id: string; target: string }>("select s.id, s.target_id as target from scans s join projects p on p.id = s.project_id where p.name = $1 and s.status = 'done' order by s.queued_at desc limit 1", [PROJECT]);
    expect(last, "the first test has to have run").toBeDefined();
    [scanId, targetId] = [last!.id, last!.target];
  }
  await query("delete from route_labels where target_id = $1", [targetId]);
  await query("delete from audit_log where subject_id = $1 and action like 'target.route_label%'", [targetId]);
  const before = await findings();

  await page.goto(`/targets/${targetId}`);
  const panel = region(page, "What matters on this target");
  // What is no route is refused at its field, and nothing is saved.
  await panel.getByLabel("Route").fill("lockers");
  await panel.getByRole("button", { name: "Label route" }).click();
  await expect(panel.getByText("Enter a path that starts with /, such as /checkout.")).toBeVisible();

  await panel.getByRole("combobox", { name: "What matters there" }).click();
  await page.getByRole("option", { name: "Personal data" }).click();
  await panel.getByLabel("Route").fill("/lockers/{id}/");
  await panel.getByLabel("Note (optional)").fill("What a customer keeps in a locker.");
  await panel.getByRole("button", { name: "Label route" }).click();
  await expect(panel.getByRole("heading", { name: "Personal data /lockers/{id}" })).toBeVisible();
  // The same label twice is said to be there already.
  await panel.getByLabel("Route").fill("/lockers/{id}");
  await panel.getByRole("button", { name: "Label route" }).click();
  await expect(panel.getByText("This route has that label already.")).toBeVisible();
  // A second label, where no finding is.
  await panel.getByRole("combobox", { name: "What matters there" }).click();
  await page.getByRole("option", { name: "Admin" }).click();
  await panel.getByLabel("Route").fill("/admin");
  await panel.getByLabel("Note (optional)").fill("");
  await panel.getByRole("button", { name: "Label route" }).click();
  await expect(panel.getByRole("heading", { name: "Admin /admin" })).toBeVisible();

  // The locker and its log are at the route. The board, the key and the shelf lead to it.
  const rows = panel.getByRole("listitem");
  await expect(rows.filter({ hasText: "/lockers/{id}" })).toContainText(/\d+ findings are at it, and \d+ more lead to it\./);
  await expect(rows.filter({ hasText: "/admin" })).toContainText("0 findings are at it.");
  await page.screenshot({ path: "screenshots/phase-5/p5-impact-labels.png", fullPage: true });
  const [saved] = await query<{ kind: string; route: string; note: string }>("select kind, route, note from route_labels where target_id = $1 and kind = 'personal_data'", [targetId]);
  expect(saved).toEqual({ kind: "personal_data", route: "/lockers/{id}", note: "What a customer keeps in a locker." });
  const audit = await query<{ action: string }>("select action from audit_log where subject_id = $1 and action like 'target.route_label%' order by at", [targetId]);
  expect(audit.map((row) => row.action)).toEqual(["target.route_labelled", "target.route_labelled"]);

  // At the route.
  const locker = await one("access:object", "/lockers/{id}");
  await page.goto(`/findings/${locker.id}`);
  const reaches = region(page, "What it reaches on this target");
  await expect(reaches).toContainText("Personal data. This finding is at /lockers/{id}, which a person labelled Personal data.");
  await expect(reaches).toContainText("The note with the label: What a customer keeps in a locker.");
  await expect(reaches).not.toContainText("Admin");
  await expect(region(page, "How it could be abused")).toContainText("What it reaches on this target, by the labels a person gave its routes, is listed below.");
  await page.screenshot({ path: "screenshots/phase-5/p5-impact-finding.png", fullPage: true });

  // One step away: the board hands out the identifier of the locker.
  const board = await one("access:identifier", "/api/board");
  await page.goto(`/findings/${board.id}`);
  await expect(reaches).toContainText("In one step it leads to a finding at /lockers/{id}, which a person labelled Personal data. Every step of that path is proven.");
  await expect(reaches.getByRole("link").filter({ hasNotText: "Labels of the target" }).first()).toHaveAttribute("href", /^\/findings\/[0-9a-f-]{36}$/);
  await expect(reaches).not.toContainText("This finding is at");

  // Two steps away: the shelf hands out the key, and the key the locker.
  const shelf = await one("access:identifier", "/shelves/{id}");
  await page.goto(`/findings/${shelf.id}`);
  await expect(reaches).toContainText("In 2 steps it leads to a finding at /lockers/{id}, which a person labelled Personal data. Every step of that path is proven.");
  await page.screenshot({ path: "screenshots/phase-5/p5-impact-leads.png", fullPage: true });

  // Nothing leads from the card to a locker, and it is said without calling the card harmless.
  const card = await one("access:field", "/api/cards/{id}");
  await page.goto(`/findings/${card.id}`);
  await expect(reaches).toContainText("This finding is at no labelled route, and no path of findings leads from it to one. That says where it is. It does not say that it is harmless.");

  // The list of findings says it too, in a mark beside each finding, and can be narrowed to what reaches a label.
  await page.goto("/findings");
  const listed = page.getByRole("listitem");
  const lockerRow = listed.filter({ hasText: "/lockers/" }).filter({ hasText: "A record can be read by someone it does not belong to" }).filter({ hasNotText: "/log" });
  await expect(lockerRow.getByText("Personal data", { exact: true }).first()).toBeVisible();
  await expect(lockerRow.getByText("Personal data", { exact: true }).first()).toHaveAttribute("title", "It is at a route that a person labelled Personal data.");
  const boardRow = listed.filter({ hasText: "/api/board" });
  await expect(boardRow.getByText("Leads to Personal data", { exact: true })).toBeVisible();
  await expect(listed.filter({ hasText: "/api/cards/" }).first()).toBeVisible();
  await expect(listed.filter({ hasText: "/api/cards/" }).getByText(/Personal data/)).toHaveCount(0);
  await page.screenshot({ path: "screenshots/phase-5/p5-impact-list.png", fullPage: true });
  await page.goto("/findings?label=personal_data");
  await expect(listed.filter({ hasText: "/api/board" })).toHaveCount(1);
  await expect(listed.filter({ hasText: "/api/cards/" })).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "Reaches" })).toContainText("Personal data");
  // Nothing is at the Admin route, and "a labelled route" is the same list as the one label that has findings.
  await page.goto("/findings?label=admin");
  await expect(page.getByText("No finding matches these filters.")).toBeVisible();
  await page.goto("/findings?label=any");
  await expect(listed.filter({ hasText: "/api/board" })).toHaveCount(1);
  await expect(listed.filter({ hasText: "/api/cards/" })).toHaveCount(0);
  // A word that is no label filters nothing.
  await page.goto("/findings?label=everything");
  await expect(listed.filter({ hasText: "/api/cards/" }).first()).toBeVisible();

  // No label moved a severity.
  expect(await findings()).toEqual(before);

  // A label that is removed is gone from every finding at once.
  await page.goto(`/targets/${targetId}`);
  await panel.getByRole("button", { name: "Remove the label Personal data from /lockers/{id}" }).click();
  await expect(panel.getByRole("heading", { name: "Personal data /lockers/{id}" })).toHaveCount(0);
  await page.goto(`/findings/${locker.id}`);
  await expect(reaches).toContainText("This finding is at no labelled route");
});
