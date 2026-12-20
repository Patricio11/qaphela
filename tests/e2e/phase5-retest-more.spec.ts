import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, type Page, test } from "@playwright/test";
import { createHeaderApp, HEADER_USERS } from "../fixtures/header-app.mjs";
import { createPathsApp, PATHS_USERS } from "../fixtures/paths-app.mjs";
import { writePlantedRepo } from "../fixtures/planted-repo.mjs";
import { leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, the retest of what the scanners, the signed-in steps and the source steps reported, through
 * the real interface, with the worker and Docker running.
 *
 * One project with a source folder (tests/fixtures/planted-repo.mjs) and two targets: the lockers of
 * the attack paths (paths-app.mjs), where the access step finds a locker that anybody signed in can
 * read, and the quay of the session checks (header-app.mjs), where signing out does not end a session.
 * Each is repaired between two retests.
 */

const PROJECT = "E2E Phase 5 retest more";
const SHOTS = "screenshots/phase-5";
const [LOCKERS, QUAY] = [4462, 4463];

const lockers = createPathsApp(LOCKERS);
const asked: string[] = [];
lockers.on("request", (req) => asked.push(`${req.method} ${req.url}`));
const quay = { open: createHeaderApp(QUAY), fixed: createHeaderApp(QUAY, { fixed: true }) };
let quayNow: http.Server = quay.open;
let repo = "";

const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
const stop = (server: http.Server) =>
  new Promise<void>((resolve) => {
    server.closeAllConnections();
    server.close(() => resolve());
  });

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  // The folder the project already names, when a test is run alone after the first one made the project.
  const [made] = await query<{ repo_path: string | null }>("select repo_path from projects where name = $1", [PROJECT]);
  repo = writePlantedRepo(made?.repo_path ?? mkdtempSync(path.join(tmpdir(), "qaphela-retest-")));
  await listen(lockers, LOCKERS);
  await listen(quayNow, QUAY);
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(async () => {
  await stop(lockers);
  await stop(quayNow);
  rmSync(repo, { recursive: true, force: true });
});

async function addIdentity(page: Page, kind: "Sign-in form" | "JSON sign-in", fields: Record<string, string>) {
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: "How it signs in" }).click();
  await page.getByRole("option", { name: kind }).click();
  for (const [label, value] of Object.entries(fields)) await dialog.getByLabel(label, { exact: true }).fill(value);
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();
}

const stepsOf = async (scanId: string) => (await query<{ tool: string; status: string }>("select tool, status from scan_steps where scan_id = $1 order by position", [scanId])).map((row) => `${row.tool} ${row.status}`);
const configOf = async (scanId: string) => (await query<{ retest: { steps: string[]; also?: string[]; signIn?: string[]; seed?: string }; people: string[] | null }>("select config->'retest' as retest, (select array_agg(i->>'label' order by i->>'label') from jsonb_array_elements(config->'identities') i) as people from scans where id = $1", [scanId]))[0];
const panel = (page: Page) => page.getByRole("region", { name: "Retest", exact: true });
const lastRetest = (page: Page) => panel(page).getByRole("listitem").first();
const SEEN = "Seen again: the finding is still there.";
const NOT_SEEN = "Looked for and not seen. Whether it is fixed is for a person to say.";

/** Start a retest from the page of a finding, wait for it, and come back to the page. The id of the retest. */
async function retest(page: Page, findingId: string): Promise<string> {
  await page.goto(`/findings/${findingId}`);
  await page.getByRole("button", { name: "Test this finding again" }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  const id = page.url().split("/").pop() ?? "";
  await expect(page.getByRole("heading", { name: /^Retest of a finding of /, level: 1 })).toBeVisible();
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  expect(leftovers()).toBe("");
  await page.getByRole("link", { name: "The finding", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/findings/${findingId}$`));
  return id;
}

/** A finding of a target that the last scan saw with these tools and no others, the lowest id first. `signed`: seen signed in. */
async function findingBy(target: string, tools: string[], more: { rule?: string; url?: string; signed?: boolean } = {}): Promise<string> {
  const rows = await query<{ id: string }>(
    `select f.id from findings f join observations o on o.finding_id = f.id join targets t on t.id = f.target_id join projects p on p.id = f.project_id
      where p.name = $1 and t.name = $2 and o.tool <> 'verify' and ($4::text is null or f.location->>'value' like $4)
      group by f.id
      having array_agg(distinct o.tool order by o.tool) = $3::text[] and ($5::text is null or bool_or(o.rule_id = $5)) and ($6::boolean is null or bool_or(o.identity is not null) = $6)
      order by f.id limit 1`,
    [PROJECT, target, [...tools].sort(), more.url ?? null, more.rule ?? null, more.signed ?? null],
  );
  expect(rows, `${target} ${tools.join("+")} ${JSON.stringify(more)}`).toHaveLength(1);
  return rows[0]?.id ?? "";
}

test("a project with a source folder, two targets with two accounts each, and a scan of both", async ({ page, context }) => {
  test.setTimeout(60 * 60_000);
  await removeProject(PROJECT);
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(PROJECT);
  await dialog.locator("[name=repoPath]").fill(repo);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await useProject(context, PROJECT);

  await registerTarget(page, { name: "Lockers", baseUrl: `http://localhost:${LOCKERS}`, profile: "Standard" });
  await page.goto("/targets");
  await page.getByRole("link", { name: "Lockers", exact: true }).click();
  for (const name of ["alice", "bob"] as const) {
    await addIdentity(page, "JSON sign-in", { Label: name, "Role (optional)": "customer", "Sign-in address": "/api/login", "Username field": "email", "Password field": "password", "Username or email": name, Password: PATHS_USERS[name].password, "Signed-in check": "/me", "Private text (optional)": PATHS_USERS[name].note });
  }
  await registerTarget(page, { name: "Quay", baseUrl: `http://localhost:${QUAY}`, profile: "Standard" });
  await page.goto("/targets");
  await page.getByRole("link", { name: "Quay", exact: true }).click();
  await addIdentity(page, "Sign-in form", { Label: "carol", "Role (optional)": "user", "Sign-in address": "/login", "Username or email": "carol", Password: HEADER_USERS.carol, "Signed-in check": "/account", "Text on that page (optional)": "Signed in as carol", "Sign-out address (optional)": "/leave" });
  await addIdentity(page, "JSON sign-in", { Label: "dave", "Role (optional)": "user", "Sign-in address": "/api/login", "Username or email": "dave", Password: HEADER_USERS.dave, "Signed-in check": "/api/me" });

  for (const name of ["Lockers", "Quay"]) {
    await startScan(page, name);
    await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
    expect(leftovers()).toBe("");
  }
});

test("a finding of the access step: everybody is signed in again, and the repaired locker is looked for and not seen", async ({ page }) => {
  test.setTimeout(40 * 60_000);
  const locker = await findingBy("Lockers", ["access"], { rule: "access:object", url: "%/lockers/%" });
  await page.goto(`/findings/${locker}`);
  await expect(panel(page)).toContainText("It crawls the target, starting also from the address of this finding, signs in as alice and bob and crawls as each of them, and runs the step access.");
  await expect(page.getByRole("region", { name: "How to check the fix" })).toContainText("signed in as alice, bob");

  const open = await retest(page, locker);
  expect(await stepsOf(open)).toEqual(["egress-proxy done", "httpx done", "katana done", "sign-in done", "katana done", "sign-in done", "katana done", "access done"]);
  const config = await configOf(open);
  expect(config?.retest.steps).toEqual(["access"]);
  expect(config?.retest.signIn).toEqual(["alice", "bob"]);
  expect(config?.people).toEqual(["alice", "bob"]);
  await expect(lastRetest(page)).toContainText(SEEN);
  // Dave is a real customer: no retest asks for what is his.
  expect(lockers.planted.strangerReads).toBe(0);
  expect(lockers.planted.writes).toBe(0);

  lockers.options.checked = true;
  const shut = await retest(page, locker);
  expect((await stepsOf(shut)).at(-1)).toBe("access done");
  await expect(lastRetest(page)).toContainText(NOT_SEEN);
  await expect(page.getByText("Now: New")).toBeVisible();
  lockers.options.checked = false;
  expect(lockers.planted.strangerReads).toBe(0);
  await page.screenshot({ path: `${SHOTS}/p5-retest-signed-in.png`, fullPage: true });

  await page.goto(`/scans/${shut}`);
  await expect(page.getByText("This is a retest: the crawl as a visitor and as alice, bob, and then only the checks that reported")).toBeVisible();
});

test("a finding that ZAP saw signed in, and our own check too: only the people who saw it are signed in, and both steps run whole", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const seen = await findingBy("Lockers", ["headers", "zap"], { signed: true });
  const who = (await query<{ identity: string }>("select distinct identity from observations where finding_id = $1 and identity is not null order by 1", [seen])).map((row) => row.identity);
  expect(who.length).toBeGreaterThan(0);
  const id = await retest(page, seen);
  const steps = await stepsOf(id);
  expect(steps.slice(0, 3)).toEqual(["egress-proxy done", "httpx done", "katana done"]);
  expect(steps.filter((step) => step.startsWith("sign-in"))).toEqual(who.map(() => "sign-in done"));
  expect(steps.filter((step) => step.startsWith("zap")).length).toBe(who.length + 1);
  expect(steps.filter((step) => step.startsWith("headers"))).toEqual(["headers done"]);
  expect(steps.some((step) => /^(access|session|nuclei|verify|config|exposure) /.test(step))).toBe(false);
  expect(steps.every((step) => step.endsWith(" done"))).toBe(true);
  expect((await configOf(id))?.retest.signIn).toEqual(who);
  await expect(lastRetest(page)).toContainText(SEEN);
});

test("a finding of nuclei, as a visitor: the crawl and nuclei, and nobody is signed in", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const headers = await findingBy("Lockers", ["nuclei"]);
  await page.goto(`/findings/${headers}`);
  await expect(panel(page)).toContainText("It crawls the target, starting also from the address of this finding, and runs the step nuclei.");
  const id = await retest(page, headers);
  expect(await stepsOf(id)).toEqual(["egress-proxy done", "httpx done", "katana done", "nuclei done"]);
  expect((await configOf(id))?.people).toBeNull();
  await expect(lastRetest(page)).toContainText(SEEN);
});

test("a finding in a package: only the source is read, nothing is sent to the target, and the package that was taken out is not seen", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const [row] = await query<{ id: string }>(
    `select f.id from findings f join observations o on o.finding_id = f.id join projects p on p.id = f.project_id
      where p.name = $1 and f.location::text like '%phpunit/phpunit%' group by f.id having array_agg(distinct o.tool order by o.tool) = array['osv-scanner', 'trivy'] order by f.id limit 1`,
    [PROJECT],
  );
  const flaw = row?.id ?? "";
  expect(flaw).not.toBe("");
  await page.goto(`/findings/${flaw}`);
  await expect(panel(page)).toContainText("It reads the source folder of the project again and runs the steps osv-scanner and trivy. Nothing is sent to the target, and the target does not have to answer.");

  asked.length = 0;
  const still = await retest(page, flaw);
  expect(await stepsOf(still)).toEqual(["egress-proxy done", "trivy done", "osv-scanner done"]);
  expect(asked).toEqual([]);
  await expect(lastRetest(page)).toContainText(SEEN);
  await page.goto(`/scans/${still}`);
  await expect(page.getByText("This is a retest: the source folder is read again, by only the checks that reported")).toBeVisible();

  // The fix: the package is taken out of the lockfile.
  const file = path.join(repo, "composer.lock");
  const lock = JSON.parse(readFileSync(file, "utf8")) as { packages: { name: string }[] };
  writeFileSync(file, JSON.stringify({ ...lock, packages: lock.packages.filter((one) => one.name !== "phpunit/phpunit") }, null, 2));
  const gone = await retest(page, flaw);
  expect(await stepsOf(gone)).toEqual(["egress-proxy done", "trivy done", "osv-scanner done"]);
  expect(asked).toEqual([]);
  await expect(lastRetest(page)).toContainText(NOT_SEEN);
  await page.screenshot({ path: `${SHOTS}/p5-retest-source.png`, fullPage: true });
});

test("a finding of the session step: the access step runs in front of it, and a session that now ends is not seen", async ({ page }) => {
  test.setTimeout(40 * 60_000);
  const logout = await findingBy("Quay", ["session"], { rule: "session:logout" });
  await page.goto(`/findings/${logout}`);
  await expect(panel(page)).toContainText("signs in as carol and dave and crawls as each of them, and runs the step session.");
  await expect(panel(page)).toContainText("The step access runs too, because session works from what it leaves.");
  await expect(panel(page)).toContainText("The session test signs each account out and in again, as in a scan.");

  const open = await retest(page, logout);
  expect(await stepsOf(open)).toEqual(["egress-proxy done", "httpx done", "katana done", "sign-in done", "katana done", "sign-in done", "katana done", "access done", "session done", "session done"]);
  expect((await configOf(open))?.retest).toMatchObject({ steps: ["session"], also: ["access"], signIn: ["carol", "dave"] });
  await expect(lastRetest(page)).toContainText(SEEN);

  // The repaired copy, at the same address.
  await stop(quayNow);
  quayNow = quay.fixed;
  await listen(quayNow, QUAY);
  await retest(page, logout);
  await expect(lastRetest(page)).toContainText(NOT_SEEN);
  // No password of an account is in anything a retest wrote.
  for (const secret of [...Object.values(HEADER_USERS), PATHS_USERS.alice.password, PATHS_USERS.bob.password]) {
    const [held] = await query<{ n: string }>(
      `select (select count(*) from observations t join scans c on c.id = t.scan_id where c.kind = 'retest' and t::text like $1) + (select count(*) from scan_step_logs t join scans c on c.id = t.scan_id where c.kind = 'retest' and t::text like $1) as n`,
      [`%${secret}%`],
    );
    expect(Number(held?.n)).toBe(0);
  }
});

test("a sign-in that does not work: the retest says that it did not look, and not that the finding is gone", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  // The locker of alice, which bob can read. Without alice nobody says which locker is hers.
  const seen = await findingBy("Lockers", ["access"], { rule: "access:object", url: "%/lockers/%" });
  const who = "alice";
  // The account's password was changed at the target, and nobody told Qaphela.
  const { password } = PATHS_USERS[who];
  PATHS_USERS[who].password = "changed-at-the-target";
  try {
    const id = await retest(page, seen);
    const steps = await query<{ tool: string; identity: string | null; status: string }>("select tool, identity, status from scan_steps where scan_id = $1 order by position", [id]);
    expect(steps.find((step) => step.tool === "sign-in" && step.identity === who)?.status).toBe("failed");
    expect(steps.find((step) => step.tool === "sign-in" && step.identity === "bob")?.status).toBe("done");
    // The access step ran to its end, with bob alone. By the name of the tool, the retest would have looked.
    expect(steps.find((step) => step.tool === "access")?.status).toBe("done");
    await expect(lastRetest(page)).toContainText(`The retest did not look for it: it did not sign in as ${who}. It says nothing about the finding.`);
    await expect(lastRetest(page)).not.toContainText("Looked for and not seen");
  } finally {
    PATHS_USERS[who].password = password;
  }
});
