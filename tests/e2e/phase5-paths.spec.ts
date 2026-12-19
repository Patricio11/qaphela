import type http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { createPathsApp, PATHS_STRANGER, PATHS_USERS } from "../fixtures/paths-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, attack paths, through the real interface, with the worker and Docker running. Two copies of
 * one app (tests/fixtures/paths-app.mjs). In the first, the notice board hands out the identifier of
 * each writer's locker, and the locker opens for whoever names it: that has to be a proven path. A shelf
 * that opens by a number names a key, and the key names the locker: a path of three steps. The shelf
 * itself and the card, which nothing hands out, have to be joined to nothing. In the second copy the
 * locker asks whose it is, and no path leads to it. Last, the first copy is repaired and scanned again:
 * the paths to the locker are no longer called proven.
 */

const PROJECT = "E2E Phase 5 paths";
const COPIES = { "Quay open": 4441, "Quay checked": 4442 } as const;
type Copy = keyof typeof COPIES;
const apps = { "Quay open": createPathsApp(4441), "Quay checked": createPathsApp(4442, { checked: true }) };
const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await Promise.all(Object.entries(COPIES).map(([name, port]) => listen(apps[name as Copy], port)));
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  for (const app of Object.values(apps)) {
    app.closeAllConnections();
    app.close();
  }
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

async function scan(page: Page, name: Copy): Promise<string> {
  const id = await startScan(page, name);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  const [step] = await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'access'", [id]);
  expect(step?.status, step?.summary).toBe("done");
  expect(leftovers()).toBe("");
  return id;
}

const where = (url: string) => new URL(url).pathname.replace(/[0-9a-f-]{36}|(?<=\/)\d+$/g, "{id}");
/** Two findings can be at one address: the record that opens, and the identifier that its answer hands out. */
const at = (title: string) => (title.startsWith("An answer hands out") ? "id at " : "");
const OPEN = ["id at /api/board > /lockers/{id} proven", "id at /api/board > /lockers/{id}/log proven", "id at /api/keys/{id} > /lockers/{id} proven", "id at /api/keys/{id} > /lockers/{id}/log proven", "id at /lockers/{id}/log > /lockers/{id} proven", "id at /lockers/{id}/log > /lockers/{id}/log proven", "id at /shelves/{id} > /api/keys/{id} proven", "id at /shelves/{id} > id at /api/keys/{id} proven"];
const accessFindings = async (scanId: string) =>
  (await query<{ rule: string; url: string }>("select distinct o.rule_id as rule, f.location->>'value' as url from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access'", [scanId])).map((row) => `${row.rule} ${where(row.url)}`).sort();
const linksOf = async (name: Copy) =>
  (
    await query<{ a: string; b: string; ta: string; tb: string; state: string; about: string }>(
      `select a.location->>'value' as a, b.location->>'value' as b, a.title as ta, b.title as tb, l.state, l.about from finding_links l
         join findings a on a.id = l.finding_id join findings b on b.id = l.related_finding_id join targets t on t.id = a.target_id join projects p on p.id = t.project_id
        where l.kind = 'leads_to' and p.name = $1 and t.name = $2`,
      [PROJECT, name],
    )
  )
    .map((row) => ({ link: `${at(row.ta)}${where(row.a)} > ${at(row.tb)}${where(row.b)} ${row.state}`, about: row.about }))
    .sort((x, y) => x.link.localeCompare(y.link));

test("a project, two copies of the app, and two test accounts each", async ({ page, context }) => {
  test.setTimeout(120_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  for (const [name, port] of Object.entries(COPIES)) {
    await registerTarget(page, { name, baseUrl: `http://localhost:${port}`, profile: "Standard" });
    await page.getByRole("link", { name, exact: true }).click();
    await expect(page.getByRole("heading", { name, level: 1 })).toBeVisible();
    for (const user of ["alice", "bob"] as const) await addIdentity(page, user);
    await expect(page.getByRole("region", { name: "Identities" })).toContainText(PATHS_USERS.bob.note);
  }
  await page.goto("/findings/paths");
  await expect(page.getByText("No attack path yet.")).toBeVisible();
});

test("the open copy: an identifier is joined to what it opens as proven, through a record that opened too, and nothing else is joined", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const id = await scan(page, "Quay open");
  expect(await accessFindings(id)).toEqual([
    "access:field /api/cards/{id}",
    "access:identifier /api/board",
    "access:identifier /api/keys/{id}",
    "access:identifier /lockers/{id}/log",
    "access:identifier /shelves/{id}",
    "access:object /api/keys/{id}",
    "access:object /lockers/{id}",
    "access:object /lockers/{id}/log",
    "access:object /shelves/{id}",
  ]);

  // Nothing leads to the shelf, which opens by a number that anybody can guess, and nothing to the card.
  const links = await linksOf("Quay open");
  expect(links.map((one) => one.link)).toEqual(OPEN);
  expect(links[0]?.about).toMatch(/^(Alice|Bob) was handed the identifier of a record \(lockers\) and used the same one in the next step, in one scan\. Nothing else was needed\.$/);

  // No severity moved: the identifier is low and what it opens is high, as each check said by itself.
  const rated = await query<{ rule: string; severity: string; verification: string }>("select distinct o.rule_id as rule, f.severity, f.verification from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access' and o.rule_id <> 'access:field'", [id]);
  expect(rated.filter((row) => row.rule === "access:identifier")).toEqual([{ rule: "access:identifier", severity: "low", verification: "verified" }]);
  expect(rated.filter((row) => row.rule === "access:object").every((row) => row.severity === "high" && row.verification === "verified")).toBe(true);

  // An identifier that was handed out is compared and never tried: the app counted no request for the stranger's locker or key.
  expect(apps["Quay open"].planted).toMatchObject({ strangerReads: 0, writes: 0 });
  // The board holds every customer's locker. What was kept of it is that of a test account.
  const kept = await query<{ text: string }>("select o.evidence::text || coalesce(o.facts::text, '') || f.description || f.location::text as text from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access'", [id]);
  for (const row of kept) for (const secret of [PATHS_STRANGER.locker, PATHS_STRANGER.key, PATHS_STRANGER.note, ...Object.values(PATHS_USERS).map((user) => user.password)]) expect(row.text.includes(secret)).toBe(false);

  // The page: the steps with the evidence first, and the drawing beside them.
  await page.goto("/findings");
  await page.getByRole("link", { name: "Attack paths", exact: true }).click();
  // The longest first: shelf, key, locker, and shelf, key, log.
  await expect(page.getByRole("heading", { name: "Path 1: 3 steps on Quay open" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Path 2: 3 steps on Quay open" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Path 7: 2 steps on Quay open" })).toBeVisible();
  await expect(page.getByRole("heading", { name: /^Path 8/ })).toHaveCount(0);
  await expect(page.getByText("Rated High, by the findings that its 2 proven links join. No finding's own severity was changed.")).toHaveCount(2);
  await expect(page.getByText("Rated High, by the findings that its one proven link joins. No finding's own severity was changed.")).toHaveCount(5);
  await expect(page.getByText("Leads to step 2: proven.")).toHaveCount(7);
  await expect(page.getByText("Leads to step 3: proven.")).toHaveCount(2);
  await expect(page.getByRole("img", { name: "A drawing of the 3 steps, in the same order as the list." })).toHaveCount(2);
  await expect(page.getByRole("img", { name: "A drawing of the 2 steps, in the same order as the list." })).toHaveCount(5);
  await expect(page.getByRole("link", { name: "An answer hands out the identifier that opens another account's record" })).toHaveCount(9);
  await page.screenshot({ path: "screenshots/phase-5/p5-paths.png", fullPage: true });

  // The finding says where it leads, from both ends.
  await page.getByRole("link", { name: "An answer hands out the identifier that opens another account's record" }).first().click();
  await expect(page.getByRole("heading", { name: "What it leads to" })).toBeVisible();
  await expect(page.getByText("This finding gives what the next one needs:")).toHaveCount(2);
  await page.screenshot({ path: "screenshots/phase-5/p5-leads-to.png", fullPage: true });
  await page.getByRole("link", { name: "A record can be read by someone it does not belong to" }).first().click();
  await expect(page.getByText("This finding needs what an earlier one gives:")).toHaveCount(1);
});

test("the open copy again: the same links, none twice", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  await scan(page, "Quay open");
  expect((await linksOf("Quay open")).map((one) => one.link)).toEqual(OPEN);
});

test("the checked copy: the locker does not open, so its identifier is nothing, and no path leads to it", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const id = await scan(page, "Quay checked");
  expect(await accessFindings(id)).toEqual(["access:field /api/cards/{id}", "access:identifier /shelves/{id}", "access:object /api/keys/{id}", "access:object /shelves/{id}"]);
  // The shelf still names the key and the key still opens: that path is there, and it ends at the key.
  expect((await linksOf("Quay checked")).map((one) => one.link)).toEqual(["id at /shelves/{id} > /api/keys/{id} proven"]);
  expect(apps["Quay checked"].planted).toMatchObject({ strangerReads: 0, writes: 0 });
  await page.goto("/findings/paths");
  await expect(page.getByRole("heading", { name: /^Path \d/ })).toHaveCount(8);
  await expect(page.getByRole("heading", { name: /2 steps on Quay checked$/ })).toHaveCount(1);
});

test("the open copy, repaired: a path to what the last scan did not see again is no longer called proven", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  apps["Quay open"].options.checked = true;
  const id = await scan(page, "Quay open");
  expect(await accessFindings(id)).toEqual(["access:field /api/cards/{id}", "access:identifier /shelves/{id}", "access:object /api/keys/{id}", "access:object /shelves/{id}"]);
  const links = await linksOf("Quay open");
  // The findings stay until a person closes them, and so do their links. Only what both ends were seen for is proven.
  expect(links.map((one) => one.link)).toEqual(OPEN.map((one) => (one === "id at /shelves/{id} > /api/keys/{id} proven" ? one : one.replace(/ proven$/, " unproven"))));
  expect(links.find((one) => one.link.startsWith("id at /api/board > /lockers/{id} "))?.about).toMatch(/The last scan that looked did not see either finding again, so this path may be closed\. It stays until the finding is closed or seen again\.$/);
  expect(links.find((one) => one.link.startsWith("id at /shelves/{id} > id at /api/keys/{id} "))?.about).toMatch(/did not see the finding that uses it again/);
  await page.goto("/findings/paths");
  await expect(page.getByRole("heading", { name: /steps on Quay open$/ })).toHaveCount(7);
  await expect(page.getByText("Not rated: no link of it is proven. No finding's own severity was changed.")).toHaveCount(6);
  await expect(page.getByText("Leads to step 2: not proven.").first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-paths-gone.png", fullPage: true });
});
