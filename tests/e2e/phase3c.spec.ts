import type http from "node:http";
import { execFileSync } from "node:child_process";
import { expect, type Page, test } from "@playwright/test";
import { createHeaderApp, HEADER_USERS } from "../fixtures/header-app.mjs";
import { createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 3C, through the real interface, with the worker and Docker running: which request headers the
 * server believes, and whether a session starts, holds and ends as it should. Two copies of one app,
 * started here, each behind a small cache. The fixed copy measures false positives.
 */

const PROJECT = "E2E Phase 3C";
const SHOTS = "screenshots/phase-3";
const COPIES = { "Quayside vulnerable": 4405, "Quayside fixed": 4406 } as const;
type Copy = keyof typeof COPIES;
const apps = { "Quayside vulnerable": createHeaderApp(4405), "Quayside fixed": createHeaderApp(4406, { fixed: true }) };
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

async function addIdentity(page: Page, kind: "Sign-in form" | "JSON sign-in", fields: Record<string, string>) {
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: "How it signs in" }).click();
  await page.getByRole("option", { name: kind }).click();
  for (const [label, value] of Object.entries(fields)) await dialog.getByLabel(label, { exact: true }).fill(value);
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  if (kind === "Sign-in form") await page.screenshot({ path: `${SHOTS}/p3c-identity-form.png` });
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();
}

async function scan(page: Page, name: Copy): Promise<string> {
  const id = await startScan(page, name);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 20 * 60_000 });
  const steps = await query<{ tool: string; status: string; summary: string }>("select tool, status, summary from scan_steps where scan_id = $1 and tool in ('headers', 'session') order by position", [id]);
  expect(steps.map((step) => step.tool)).toEqual(["headers", "session", "session"]);
  for (const step of steps) expect(step.status, step.summary).toBe("done");
  expect(leftovers()).toBe("");
  return id;
}

const ours = (scanId: string) =>
  query<{ id: string; rule: string; url: string; param: string | null; severity: string; verification: string }>(
    "select distinct f.id, o.rule_id as rule, f.location->>'value' as url, f.location->>'param' as param, f.severity, f.verification from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool in ('headers', 'session')",
    [scanId],
  );

test("a project with both copies, and two test accounts each", async ({ page }) => {
  test.setTimeout(120_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  for (const [name, port] of Object.entries(COPIES)) {
    await registerTarget(page, { name, baseUrl: `http://localhost:${port}`, profile: "Standard" });
    await page.goto("/targets");
    await page.getByRole("link", { name, exact: true }).click();
    await addIdentity(page, "Sign-in form", { Label: "carol", "Role (optional)": "user", "Sign-in address": "/login", "Username or email": "carol", Password: HEADER_USERS.carol, "Signed-in check": "/account", "Text on that page (optional)": "Signed in as carol", "Sign-out address (optional)": "/leave" });
    await addIdentity(page, "JSON sign-in", { Label: "dave", "Role (optional)": "user", "Sign-in address": "/api/login", "Username or email": "dave", Password: HEADER_USERS.dave, "Signed-in check": "/api/me" });
  }
  const rows = await query<{ path: string; method: string }>("select i.settings->>'logoutPath' as path, i.settings->>'logoutMethod' as method from scan_identities i join projects p on p.id = i.project_id where p.name = $1 and i.label = 'carol'", [PROJECT]);
  expect(rows).toEqual([{ path: "/leave", method: "POST" }, { path: "/leave", method: "POST" }]);
});

test("the application's own routing names are saved with the scope", async ({ page }) => {
  await page.goto("/targets");
  await page.getByRole("button", { name: "Edit target Quayside fixed" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Routing headers and fields of your own (optional)").fill("X-Quay-Do: delete");
  await dialog.getByRole("button", { name: "Save target" }).click();
  await expect(dialog.getByText(/is not a name/)).toBeVisible();
  await dialog.getByLabel("Routing headers and fields of your own (optional)").fill("X-Quay-Do");
  await page.screenshot({ path: `${SHOTS}/p3c-target-form.png` });
  await dialog.getByRole("button", { name: "Save target" }).click();
  await expect(dialog).toBeHidden();
  const [row] = await query<{ names: string[] }>("select t.scope->'overrideNames' as names from targets t join projects p on p.id = t.project_id where p.name = $1 and t.name = 'Quayside fixed'", [PROJECT]);
  expect(row?.names).toEqual(["X-Quay-Do"]);
});

test("the vulnerable copy: every planted flaw is found, and no visitor is given a changed page", async ({ page }) => {
  test.setTimeout(25 * 60_000);
  const { planted } = apps["Quayside vulnerable"];
  const id = await scan(page, "Quayside vulnerable");
  const found = await ours(id);
  expect(found.map((f) => `${f.rule} ${new URL(f.url).pathname} ${f.param ?? ""}`.trim()).sort()).toEqual(
    [
      "headers:bypass /staff referer",
      "headers:bypass /staff x-forwarded-for",
      "headers:bypass /vault x-original-url",
      "headers:cache-poisoning / x-forwarded-host",
      "headers:cookie-httponly /login sid",
      "headers:cookie-samesite /login sid",
      "headers:cors /api/me origin",
      "headers:csp /",
      "headers:framing / x-frame-options",
      "headers:host / host",
      "headers:nosniff / x-content-type-options",
      "session:cookie-httponly /login sid",
      "session:cookie-samesite /login sid",
      "session:fixation /login",
      "session:forged /api/me authorization",
      "session:lifetime /api/me authorization",
      "session:logout /leave",
    ].sort(),
  );
  expect(planted.poisoned).toBe(0);
  expect(planted.logouts).toBe(1);
  // Two sign-ins each, for the scan and for the session check, and one signing out. A Standard scan writes nothing else.
  expect([...planted.writes].sort()).toEqual(["POST /api/login", "POST /api/login", "POST /leave", "POST /login", "POST /login"]);
  const requests = await proxyRequests(id);
  expect(requests.filter((r) => r.decision === "allow" && !["GET", "HEAD", "OPTIONS", "CONNECT"].includes(r.method) && r.kind !== "login")).toEqual([]);

  // The sign-in page hands the cookie out before anyone signs in, so both steps see its flags. Each is one finding.
  for (const flag of ["httponly", "samesite"]) expect(new Set(found.filter((f) => f.rule.endsWith(`:cookie-${flag}`)).map((f) => f.id)).size).toBe(1);

  // ZAP reports the missing policy too. It is one finding.
  const [csp] = await query<{ tools: string[] }>("select array_agg(distinct o.tool order by o.tool) as tools from observations o where o.scan_id = $1 and o.finding_id = $2", [id, found.find((f) => f.rule === "headers:csp")?.id]);
  expect(csp?.tools).toEqual(["headers", "zap"]);

  await page.screenshot({ path: `${SHOTS}/p3c-scan.png`, fullPage: true });
  for (const [shot, rule] of [["poisoning", "headers:cache-poisoning"], ["logout", "session:logout"]] as const) {
    await page.goto(`/findings/${found.find((f) => f.rule === rule)?.id}`);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    if (shot === "logout") await expect(page.getByText(/^POST http:\/\/localhost:4405\/leave$/)).toBeVisible();
    await page.screenshot({ path: `${SHOTS}/p3c-finding-${shot}.png`, fullPage: true });
  }
});

test("the fixed copy: nothing is reported", async ({ page }) => {
  test.setTimeout(25 * 60_000);
  const id = await scan(page, "Quayside fixed");
  expect(await ours(id)).toEqual([]);
  expect(apps["Quayside fixed"].planted).toMatchObject({ poisoned: 0, logouts: 1 });
});

test("no session, token or password is anywhere in the database", () => {
  const dump = execFileSync("docker", ["exec", "qaphela-db-1", "pg_dump", "-U", "qaphela", "--inserts", "qaphela"], { encoding: "utf8", maxBuffer: 1024 * 1024 * 1024 });
  const secrets = [...Object.values(apps).flatMap((app) => app.planted.secrets), ...Object.values(HEADER_USERS)];
  expect(secrets.length).toBeGreaterThan(8);
  expect(secrets.filter((secret) => dump.includes(secret))).toEqual([]);
});
