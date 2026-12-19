import type http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { createPathsApp, PATHS_STRANGER, PATHS_USERS } from "../fixtures/paths-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, attack paths, through the real interface, with the worker and Docker running. Two copies of
 * one app (tests/fixtures/paths-app.mjs). In the first, the notice board hands out the identifier of
 * each writer's locker, and the locker opens for whoever names it: that has to be one proven path, and
 * the key, which opens as well and whose identifier nobody is handed, has to be joined to nothing. In
 * the second the locker asks whose it is, and there is no path at all.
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
const accessFindings = async (scanId: string) =>
  (await query<{ rule: string; url: string }>("select distinct o.rule_id as rule, f.location->>'value' as url from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access'", [scanId])).map((row) => `${row.rule} ${where(row.url)}`).sort();
const linksOf = async (name: Copy) =>
  (
    await query<{ a: string; b: string; state: string; about: string }>(
      `select a.location->>'value' as a, b.location->>'value' as b, l.state, l.about from finding_links l
         join findings a on a.id = l.finding_id join findings b on b.id = l.related_finding_id join targets t on t.id = a.target_id join projects p on p.id = t.project_id
        where l.kind = 'leads_to' and p.name = $1 and t.name = $2`,
      [PROJECT, name],
    )
  )
    .map((row) => ({ link: `${where(row.a)} > ${where(row.b)} ${row.state}`, about: row.about }))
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

test("the open copy: the identifier on the board is joined to what it opens as proven, and the key to nothing", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const id = await scan(page, "Quay open");
  expect(await accessFindings(id)).toEqual(["access:field /api/cards/{id}", "access:identifier /api/board", "access:object /api/keys/{id}", "access:object /lockers/{id}", "access:object /lockers/{id}/log", "access:object /shelves/{id}"]);

  const links = await linksOf("Quay open");
  expect(links.map((one) => one.link)).toEqual(["/api/board > /lockers/{id} proven", "/api/board > /lockers/{id}/log proven"]);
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
  await expect(page.getByRole("heading", { name: "Path 1: 2 steps on Quay open" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Path 2: 2 steps on Quay open" })).toBeVisible();
  await expect(page.getByRole("heading", { name: /^Path 3/ })).toHaveCount(0);
  await expect(page.getByText("Rated High, by the findings that its one proven link joins. No finding's own severity was changed.")).toHaveCount(2);
  await expect(page.getByText("Leads to step 2: proven.")).toHaveCount(2);
  await expect(page.getByRole("img", { name: "A drawing of the 2 steps, in the same order as the list." })).toHaveCount(2);
  await expect(page.getByRole("link", { name: "An answer hands out the identifier that opens another account's record" })).toHaveCount(2);
  await expect(page.getByText("/api/keys/")).toHaveCount(0);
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
  expect((await linksOf("Quay open")).map((one) => one.link)).toEqual(["/api/board > /lockers/{id} proven", "/api/board > /lockers/{id}/log proven"]);
});

test("the checked copy: the locker does not open, so nothing is handed out that matters, and there is no path", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const id = await scan(page, "Quay checked");
  expect(await accessFindings(id)).toEqual(["access:field /api/cards/{id}", "access:object /api/keys/{id}", "access:object /shelves/{id}"]);
  expect(await linksOf("Quay checked")).toEqual([]);
  expect(apps["Quay checked"].planted).toMatchObject({ strangerReads: 0, writes: 0 });
  await page.goto("/findings/paths");
  await expect(page.getByRole("heading", { name: /^Path \d/ })).toHaveCount(2);
  await expect(page.getByText("Quay checked")).toHaveCount(0);
});
