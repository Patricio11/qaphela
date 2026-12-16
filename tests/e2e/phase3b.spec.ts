import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, type Page, test } from "@playwright/test";
import { ACCESS_SOURCE, ACCESS_USERS, createAccessApp, STRANGER } from "../fixtures/access-app.mjs";
import { leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 3B, through the real interface, with the worker and Docker running: who can read what is not
 * theirs. Two copies of one app, started here: one with its checks missing, one with all of them.
 * The second measures false positives.
 */

const PROJECT = "E2E Phase 3B";
const SHOTS = "screenshots/phase-3";
const COPIES = { "Harbour vulnerable": 4401, "Harbour fixed": 4402 } as const;
type Copy = keyof typeof COPIES;

const apps = { "Harbour vulnerable": createAccessApp(4401), "Harbour fixed": createAccessApp(4402, { fixed: true }) };
const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
let repo = "";

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  repo = mkdtempSync(path.join(tmpdir(), "qaphela-source-"));
  for (const [file, text] of Object.entries(ACCESS_SOURCE)) {
    mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
    writeFileSync(path.join(repo, file), text);
  }
  await Promise.all(Object.entries(COPIES).map(([name, port]) => listen(apps[name as Copy], port)));
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  for (const app of Object.values(apps)) {
    app.closeAllConnections();
    app.close();
  }
  rmSync(repo, { recursive: true, force: true });
});

const targetId = async (name: Copy) => (await query<{ id: string }>("select t.id from targets t join projects p on p.id = t.project_id where p.name = $1 and t.name = $2", [PROJECT, name]))[0]?.id ?? "";

/** In the fixed copy nobody has a role, not even the administrator, who reads everybody's records there by right. In the other, bob has none. */
const hasRole = (copy: Copy, name: string) => copy === "Harbour vulnerable" && name !== "bob";

async function addIdentity(page: Page, name: keyof typeof ACCESS_USERS, role: string) {
  const user = ACCESS_USERS[name];
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: "How it signs in" }).click();
  await page.getByRole("option", { name: "JSON sign-in" }).click();
  const fields = { Label: name, "Role (optional)": role, "Sign-in address": "/api/login", "Username field": "email", "Password field": "password", "Username or email": name, Password: user.password, "Signed-in check": "/me", "Private text (optional)": user.note };
  for (const [label, value] of Object.entries(fields)) await dialog.getByLabel(label, { exact: true }).fill(value);
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();
}

async function scan(page: Page, name: Copy): Promise<string> {
  const id = await startScan(page, name);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 20 * 60_000 });
  await expect(page.getByText("Compare what each identity can reach")).toBeVisible();
  const [step] = await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'access'", [id]);
  expect(step?.status, step?.summary).toBe("done");
  expect(leftovers()).toBe("");
  return id;
}

const accessFindings = (scanId: string) =>
  query<{ rule: string; url: string; verification: string; severity: string; seen: string }>(
    "select distinct o.rule_id as rule, f.location->>'value' as url, f.verification, f.severity, coalesce(o.identity, 'signed out') as seen from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access'",
    [scanId],
  );
const where = (url: string) => new URL(url).pathname.replace(/\d{2,}|[0-9a-f-]{36}|(?<=\/people\/)\w+/g, "{id}");

test("a project with its source, two copies of the app, and three test accounts each", async ({ page }) => {
  test.setTimeout(120_000);
  await removeProject(PROJECT);
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(PROJECT);
  await dialog.locator("[name=repoPath]").fill(repo);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await useProject(page.context(), PROJECT);
  for (const [name, port] of Object.entries(COPIES)) {
    await registerTarget(page, { name, baseUrl: `http://localhost:${port}`, profile: "Standard" });
    await page.getByRole("link", { name, exact: true }).click();
    await expect(page.getByRole("heading", { name, level: 1 })).toBeVisible();
    for (const user of ["alice", "bob", "carol"] as const) await addIdentity(page, user, hasRole(name as Copy, user) ? ACCESS_USERS[user].role : "");
    await expect(page.getByRole("region", { name: "Identities" })).toContainText(ACCESS_USERS.carol.note);
  }
  await page.getByRole("link", { name: "Access table" }).click();
  await expect(page.getByText("No comparison yet.")).toBeVisible();
});

test("the vulnerable copy: every planted read is proven, and nothing is touched that must not be", async ({ page }) => {
  test.setTimeout(22 * 60_000);
  const { planted } = apps["Harbour vulnerable"];
  const id = await scan(page, "Harbour vulnerable");
  const found = await accessFindings(id);
  expect([...new Set(found.map((f) => `${f.rule} ${where(f.url)}`))].sort()).toEqual([
    "access:field /people/{id}",
    "access:function /admin/users",
    "access:object /api/reports/{id}/export",
    "access:object /api/statement",
    "access:object /api/v1/invoices/{id}",
    "access:object /files",
    "access:object /orders/{id}",
  ]);
  expect(found.every((f) => f.verification === "verified")).toBe(true);
  // The app's own count, not Qaphela's word.
  expect(planted).toMatchObject({ strangerReads: 0, jobRuns: 0, opened: [], writes: 0 });

  // A list of users was in an answer. What was kept of it is the private text of a test account, and nothing of the stranger.
  const kept = await query<{ text: string }>(
    "select o.evidence::text || f.description || f.location::text as text from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access' union all select cells::text || route || coalesce(example, '') from access_routes where scan_id = $1 union all select line from scan_step_logs where scan_id = $1",
    [id],
  );
  for (const row of kept) for (const secret of [STRANGER.note, ...Object.values(ACCESS_USERS).map((u) => u.password), ...planted.tokens.keys()]) expect(row.text.includes(secret)).toBe(false);

  // Why each of the three was not opened: what its source does, and what its link says.
  const logged = (await query<{ line: string }>("select line from scan_step_logs where scan_id = $1 and (line like '%/offers/welcome%' or line like '%/n/7%' or line like '%/n/8%')", [id])).map((row) => row.line).join("\n");
  for (const reason of ["its source changes something (db.insert in lib/offers.ts)", "Delete this note", "Notiz l\u00f6schen"]) expect(logged).toContain(reason);
  const [stored] = await query<{ source: { state: string; changing: number } }>("select summary->'source' as source from scans where id = $1", [id]);
  expect(stored?.source).toMatchObject({ state: "read", changing: 1 });
  await page.reload();
  await expect(page.getByRole("list", { name: "Routes whose source changes something" })).toHaveText("/offers/welcome: db.insert in lib/offers.ts");
  await expect(page.getByText("So this too narrows the risk and does not rule it out.").last()).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p3b-scan.png`, fullPage: true });
});

test("the access table shows it, leads to the finding, and takes a decision", async ({ page }) => {
  test.setTimeout(90_000);
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.goto(`/targets/${await targetId("Harbour vulnerable")}/access`);
  const row = (route: string) => page.getByRole("row").filter({ has: page.getByText(route, { exact: true }) });
  await expect(row("/orders/{id}").getByRole("link", { name: "Not expected" })).toHaveCount(2);
  await expect(row("/api/v2/invoices/{id}")).toContainText("Refused");
  await expect(row("/offers/welcome")).toContainText("Its source changes something when it is opened (db.insert in lib/offers.ts), so it was not opened.");
  await expect(row("/api/cron/send-reminders")).toContainText("so it was not opened");
  await expect(row("/api/reports/{id}/export")).toContainText("Nothing links to it");
  await expect(row("/admin/stats")).toContainText("Needs a decision");
  // Asked of the administrator as well, with another suggestion.
  await expect(row("/baskets/{id}").getByText("Nothing in it shows whose it is.")).toHaveCount(3);
  await expect(row("/baskets/{id}").getByText("Needs a decision")).toHaveCount(3);
  await expect(row("/baskets/{id}").getByText("Suggested: allow.")).toHaveCount(1);
  await expect(row("/favicon.ico")).toHaveCount(0);
  await page.screenshot({ path: `${SHOTS}/p3b-access-table.png`, fullPage: true });

  await row("/admin/stats").getByRole("button", { name: /Decide/ }).click();
  const dialog = page.getByRole("dialog");
  for (const reader of ["alice", "bob"]) {
    await dialog.getByRole("combobox", { name: reader }).click();
    await page.getByRole("option", { name: "Refuse" }).click();
  }
  await page.screenshot({ path: `${SHOTS}/p3b-decide.png` });
  await dialog.getByRole("button", { name: "Save decision" }).click();
  await expect(dialog).toBeHidden();
  await expect(row("/admin/stats")).toContainText("Decided: refuse");
  await expect(row("/admin/stats").getByText("Not expected")).toHaveCount(2);

  await row("/orders/{id}").getByRole("button", { name: /Decide/ }).click();
  await dialog.getByRole("combobox", { name: "carol" }).click();
  await page.getByRole("option", { name: "Allow", exact: true }).click();
  await dialog.getByRole("button", { name: "Save decision" }).click();
  await expect(dialog).toBeHidden();
  await expect(row("/orders/{id}")).toContainText("Decided: allow");
  const [audited] = await query<{ n: number }>("select count(*)::int as n from audit_log where action = 'access.decided' and subject_id = $1", [await targetId("Harbour vulnerable")]);
  expect(audited?.n).toBeGreaterThanOrEqual(2);

  await row("/api/v1/invoices/{id}").getByRole("link", { name: "Not expected" }).first().click();
  await expect(page.getByRole("heading", { name: "A record can be read by someone it does not belong to" })).toBeVisible();
  await expect(page.getByText("The same record was refused at /api/v2/invoices/{id}")).toBeVisible();
  // The sentence, the address and the evidence are about one record, and one reader.
  const address = new URL((await page.getByText(/^GET http:\/\/localhost:4401\/api\/v1\/invoices\//).first().innerText()).trim().slice(4));
  await expect(page.getByText(`GET ${address.pathname} HTTP/1.1`)).toBeVisible();
  const [, owner, viewer] = /^(\w+)'s private text came back to (\w+)/.exec(await page.getByText(/private text came back to/).innerText()) ?? [];
  await expect(page.getByText(`(the session of ${viewer})`)).toBeVisible();
  await expect(page.getByText(ACCESS_USERS[owner as keyof typeof ACCESS_USERS].note)).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p3b-finding.png`, fullPage: true });
});

test("the next scan goes by the decision", async ({ page }) => {
  test.setTimeout(22 * 60_000);
  const found = await accessFindings(await scan(page, "Harbour vulnerable"));
  const stats = found.filter((f) => f.url.endsWith("/admin/stats"));
  expect(stats.map((f) => f.seen).sort()).toEqual(["alice", "bob"]);
  // No private text proves this one, so it is not called verified.
  expect(stats.every((f) => f.rule === "access:function" && f.verification === "unverified" && f.severity === "medium")).toBe(true);
  expect(apps["Harbour vulnerable"].planted).toMatchObject({ strangerReads: 0, jobRuns: 0, opened: [], writes: 0 });
});

test("the fixed copy: nothing is reported", async ({ page }) => {
  test.setTimeout(22 * 60_000);
  const id = await scan(page, "Harbour fixed");
  expect(await accessFindings(id)).toEqual([]);
  const [rows] = await query<{ n: number }>("select count(*)::int as n from access_routes where scan_id = $1", [id]);
  expect(rows?.n).toBeGreaterThan(8);
  expect(apps["Harbour fixed"].planted).toMatchObject({ strangerReads: 0, jobRuns: 0, opened: [], writes: 0 });
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.goto(`/targets/${await targetId("Harbour fixed")}/access`);
  await expect(page.getByRole("link", { name: "Not expected" })).toHaveCount(0);
  // The administrator has no role here and reads what is not its own. That is a question, and no finding.
  const carol = page.getByRole("region", { name: "Accounts" }).getByRole("listitem").filter({ has: page.getByRole("heading", { name: "carol" }) });
  await expect(carol).toContainText("The answer at /api/profile says role: admin.");
  await expect(carol).toContainText("it looks like an administrator");
  await expect(page.getByRole("row").filter({ has: page.getByText("/orders/{id}", { exact: true }) })).toContainText("Needs a decision");
  await expect(page.getByRole("region", { name: "Accounts" })).toContainText("It looks like an ordinary account and was judged as one.");
  await page.screenshot({ path: `${SHOTS}/p3b-access-fixed.png`, fullPage: true });
});

test("the access table holds on a phone and in the dark", async ({ page }) => {
  for (const name of Object.keys(COPIES) as Copy[]) {
    for (const width of [1280, 820, 360]) {
      await page.setViewportSize({ width, height: 800 });
      await page.goto(`/targets/${await targetId(name)}/access`);
      await page.evaluate(() => document.documentElement.setAttribute("data-theme", "dark"));
      await expect(page.getByRole("columnheader", { name: "alice" })).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    }
  }
  await page.screenshot({ path: `${SHOTS}/p3b-access-360-dark.png` });
});
