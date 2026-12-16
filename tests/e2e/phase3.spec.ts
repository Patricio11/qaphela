import { execFileSync } from "node:child_process";
import type net from "node:net";
import { expect, type Page, test } from "@playwright/test";
import { createScanAuthority } from "../../scanner-images/egress-proxy/certs";
import { createPlantedApp, overTls, PLANTED_USERS } from "../fixtures/planted-app.mjs";
import { createProject, leftovers, openAll, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 3A, through the real interface, on a production build with the worker and Docker running:
 * saved identities, signing in, a scan that looks as each of them, recorded requests and imports.
 *
 * The target is the planted app, started here. Its two accounts exist only in that process.
 */

const PROJECT = "E2E Phase 3";
const PORT = 4397;
const TLS_PORT = 4398;
const BASE = `http://localhost:${PORT}`;
const SHOTS = "screenshots/phase-3";
const HAR_SECRET = "har-session-5f1e9c77";

const app = createPlantedApp(PORT);
const tlsApp = createPlantedApp(TLS_PORT);
// eslint-disable-next-line no-restricted-syntax -- a certificate has to be valid now, on the real clock
const secure = overTls(tlsApp, createScanAuthority(new Date()).contextFor("localhost"));

/** Every request that was not a read, with its path. Only sign-ins may be in it. */
const writes: string[] = [];
let opened: string[] = [];
let dropBob = false;
for (const server of [app, tlsApp]) {
  server.on("request", (req) => {
    opened.push(req.url ?? "");
    if (!["GET", "HEAD", "OPTIONS"].includes(req.method ?? "")) writes.push(`${req.method} ${req.url}`);
  });
}
// Half way through user B's crawl the app forgets every token, as a restart would.
app.on("request", (req) => {
  if (dropBob && req.url === "/about" && req.headers.authorization) {
    dropBob = false;
    app.planted.tokens.clear();
  }
});

const listen = (server: net.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({}, testInfo) => {
  if (testInfo.title.startsWith("an identity")) await removeProject(PROJECT);
  await Promise.all([listen(app, PORT), listen(secure, TLS_PORT)]);
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  for (const server of [app, tlsApp]) server.closeAllConnections();
  app.close();
  secure.close();
});

async function openTarget(page: Page, name: string) {
  await page.goto("/targets");
  await page.getByRole("link", { name, exact: true }).click();
  await expect(page.getByRole("heading", { name, level: 1 })).toBeVisible();
}

const identityRow = (page: Page, label: string) => page.getByRole("region", { name: "Identities" }).getByRole("listitem").filter({ hasText: label });

async function addIdentity(page: Page, values: { label: string; kind: "Sign-in form" | "JSON sign-in"; fields: Record<string, string> }) {
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: "How it signs in" }).click();
  await page.getByRole("option", { name: values.kind }).click();
  await dialog.getByLabel("Label").fill(values.label);
  await dialog.getByLabel("Role").fill("user");
  for (const [label, value] of Object.entries(values.fields)) await dialog.getByLabel(label, { exact: true }).fill(value);
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();
  await expect(identityRow(page, values.label)).toBeVisible();
}

const ALICE = { "Sign-in address": "/login", "Username field": "email", "Password field": "pass", "Username or email": "alice", Password: PLANTED_USERS.alice, "Signed-in check": "/account", "Text on that page (optional)": "Signed in as alice" };
const BOB = { "Sign-in address": "/api/login", "Username field": "email", "Password field": "password", "Username or email": "bob", Password: PLANTED_USERS.bob, "Where the token is (optional)": "data.token", "Signed-in check": "/api/me" };

test("an identity must be a confirmed test account, and its password is never shown again", async ({ page }) => {
  await createProject(page, PROJECT);
  await registerTarget(page, { name: "Planted accounts", baseUrl: BASE, profile: "Standard" });
  await openTarget(page, "Planted accounts");

  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Label").fill("user A");
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog.getByText("Tick the box to confirm. Qaphela does not sign in as a real person.")).toBeVisible();
  await expect(dialog.getByText("Enter the credential.")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p3-identity-form.png` });
  await dialog.getByRole("button", { name: "Cancel" }).click();

  await addIdentity(page, { label: "user A", kind: "Sign-in form", fields: { ...ALICE, Password: "wrong-password-1" } });
  await addIdentity(page, { label: "user B", kind: "JSON sign-in", fields: BOB });
  await page.reload();
  expect(await page.content()).not.toContain(PLANTED_USERS.bob);
  await page.getByRole("button", { name: "Edit identity user B" }).click();
  await expect(page.getByRole("dialog").getByLabel("Password", { exact: true })).toHaveValue("");
  expect(await page.content()).not.toContain(PLANTED_USERS.bob);

  const rows = await query<{ secret: string }>("select i.secret from scan_identities i join projects p on p.id = i.project_id where p.name = $1", [PROJECT]);
  expect(rows).toHaveLength(2);
  for (const row of rows) expect(row.secret).toMatch(/^v1:[A-Za-z0-9+/=]+$/);
});

test("a sign-in can be checked without a scan, and says in words what is wrong", async ({ page }) => {
  test.setTimeout(120_000);
  await openTarget(page, "Planted accounts");
  const a = identityRow(page, "user A");
  await page.getByRole("button", { name: "Check the sign-in of user A" }).click();
  await expect(a.getByText("Failed")).toBeVisible({ timeout: 60_000 });
  await expect(a.getByText("The sign-in form answered 401. Check the field names and the password.")).toBeVisible();
  // One wrong password, sent once: an account is never locked out by retries.
  expect(app.planted.failedLogins).toBe(1);

  await page.getByRole("button", { name: "Edit identity user A" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Password", { exact: true }).fill(PLANTED_USERS.alice);
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  await dialog.getByRole("button", { name: "Save identity" }).click();
  await expect(dialog).toBeHidden();
  for (const label of ["user A", "user B"]) {
    await page.getByRole("button", { name: `Check the sign-in of ${label}` }).click();
    await expect(identityRow(page, label).getByText("Worked")).toBeVisible({ timeout: 60_000 });
  }
  expect(leftovers()).toBe("");
});

test("recorded traffic is imported without its credentials, its answers or anything out of scope", async ({ page }) => {
  const entry = (method: string, url: string, body?: string) => ({
    request: { method, url, headers: [{ name: "Cookie", value: `session=${HAR_SECRET}` }, { name: "Content-Type", value: "application/json" }], ...(body ? { postData: { text: body } } : {}) },
    response: { status: 200, content: { mimeType: "text/html", text: `someone's page ${HAR_SECRET}` } },
  });
  const har = JSON.stringify({ log: { entries: [entry("GET", `${BASE}/products?id=7&from=har`), entry("GET", `${BASE}/account/orders/1/delete`), entry("POST", `${BASE}/api/orders`, `{"qty":1,"token":"${HAR_SECRET}"}`), entry("GET", "https://elsewhere.example/a")] } });
  await openTarget(page, "Planted accounts");
  const panel = page.getByRole("region", { name: "Recorded traffic" });
  await panel.getByRole("button", { name: "Import" }).click();
  await expect(panel.getByText("Choose a file first.")).toBeVisible();
  await panel.getByLabel("HAR file or saved Burp items").setInputFiles({ name: "session.har", mimeType: "application/json", buffer: Buffer.from(har) });
  await panel.getByRole("button", { name: "Import" }).click();
  await expect(panel.getByRole("row", { name: /session\.har/ })).toContainText("Browser (HAR)");
  await expect(page.getByText("Imported 3 requests.", { exact: true })).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p3-target.png`, fullPage: true });
  const stored = await query<{ row: string }>("select row_to_json(e)::text as row from exchanges e join projects p on p.id = e.project_id where p.name = $1", [PROJECT]);
  expect(stored).toHaveLength(3);
  expect(JSON.stringify(stored)).not.toContain(HAR_SECRET);
});

test("a Standard scan looks as each identity, only reads, and signs in again when the session drops", async ({ page }) => {
  test.setTimeout(1_200_000);
  Object.assign(app.planted, { logins: 0, failedLogins: 0, logouts: 0, deletes: 0 });
  writes.length = 0;
  opened = [];
  dropBob = true;
  const scanId = await startScan(page, "Planted accounts");
  await expect(page.getByText("Sign in as user A")).toBeVisible();
  await expect(scanStatus(page)).toContainText("Done", { timeout: 1_140_000 });

  // The target's own count, not Qaphela's word for it.
  expect(app.planted).toMatchObject({ failedLogins: 0, logouts: 0, deletes: 0 });
  expect(dropBob).toBe(false);
  // One each for the scan, one more after the session dropped, and one each for the session check.
  expect(app.planted.logins).toBe(5);
  expect(writes.sort()).toEqual(["POST /api/login", "POST /api/login", "POST /api/login", "POST /login", "POST /login"]);
  // The imported page was visited. The imported link that deletes was not.
  expect(opened.some((url) => url.includes("from=har"))).toBe(true);

  await expect(page.getByText("user A (user), user B (user)")).toBeVisible();
  await expect(page.getByText(/Not opened, because they look like/)).toContainText("/account/orders/1/delete, /logout");
  await page.screenshot({ path: `${SHOTS}/p3-scan.png`, fullPage: true });

  // Only a signed-in user sees the settings page, so only the signed-in pass can have found this.
  const [finding] = await query<{ id: string; identity: string; url: string }>(
    "select f.id, o.identity, f.location->>'value' as url from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and f.title = 'Private IP Disclosure'",
    [scanId],
  );
  expect(finding).toMatchObject({ identity: "user A", url: `${BASE}/account/settings` });
  await page.goto(`/findings/${finding?.id}`);
  await expect(page.getByText(/signed in as user A/)).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p3-finding-as-identity.png`, fullPage: true });

  await page.goto(`/scans/${scanId}/requests`);
  await page.getByRole("navigation", { name: "Requested by" }).getByRole("link", { name: /user A/ }).click();
  await expect(page.getByRole("link", { name: /user A/ })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("listitem").filter({ hasText: "signed out" })).toHaveCount(0);
  const settings = page.getByRole("listitem").filter({ hasText: "GET /account/settings" }).first();
  await settings.locator("summary").click();
  await expect(settings.getByText("[the session of user A goes here]")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p3-recorded-requests.png`, fullPage: true });

  expect(leftovers()).toBe("");
});

test("an https target is scanned signed in, with the same limits inside TLS", async ({ page }) => {
  test.setTimeout(900_000);
  await registerTarget(page, { name: "Planted over TLS", baseUrl: `https://localhost:${TLS_PORT}`, profile: "Recon" });
  await openTarget(page, "Planted over TLS");
  await addIdentity(page, { label: "user A", kind: "Sign-in form", fields: ALICE });
  writes.length = 0;
  const scanId = await startScan(page, "Planted over TLS");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 840_000 });
  expect(tlsApp.planted).toMatchObject({ logins: 1, failedLogins: 0, logouts: 0, deletes: 0 });
  expect(writes).toEqual(["POST /login"]);
  await expect(page.getByText(/A browser would not trust it/)).toBeVisible();
  const [row] = await query<{ identity: string; status_code: number }>("select identity, status_code from scan_urls where scan_id = $1 and url like '%/account/settings'", [scanId]);
  expect(row).toEqual({ identity: "user A", status_code: 200 });
  // The raw relay is open for this one step, and the TLS test still gets through it.
  const [tls] = await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'testssl'", [scanId]);
  expect(tls?.status, tls?.summary).toBe("done");
  expect((await proxyRequests(scanId)).filter((r) => r.kind === "relay" && r.decision === "deny")).toEqual([]);
  await openAll(page, /^Show log/);
});

test("no credential is anywhere in the database, and every identity change is in the audit log", async () => {
  const dump = execFileSync("docker", ["exec", "qaphela-db-1", "pg_dump", "-U", "qaphela", "--inserts", "qaphela"], { encoding: "utf8", maxBuffer: 1024 * 1024 * 1024 });
  const sessions = [app, tlsApp].flatMap((server) => [...server.planted.sessions.keys(), ...server.planted.tokens.keys()]);
  expect(sessions.length).toBeGreaterThan(0);
  for (const secret of [PLANTED_USERS.alice, PLANTED_USERS.bob, HAR_SECRET, "wrong-password-1", ...sessions]) expect(dump.includes(secret)).toBe(false);

  const actions = await query<{ action: string }>("select distinct a.action from audit_log a join projects p on p.id = a.project_id where p.name = $1", [PROJECT]);
  expect(actions.map((a) => a.action)).toEqual(expect.arrayContaining(["identity.created", "identity.updated", "identity.checked", "traffic.imported"]));
});

test("the new screens hold on a phone and in the dark", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  const [target] = await query<{ id: string }>("select t.id from targets t join projects p on p.id = t.project_id where p.name = $1 and t.name = 'Planted accounts'", [PROJECT]);
  const [scan] = await query<{ id: string }>("select id from scans where target_id = $1 order by queued_at desc limit 1", [target?.id]);
  for (const [name, path] of [["target", `/targets/${target?.id}`], ["requests", `/scans/${scan?.id}/requests`]] as const) {
    await page.emulateMedia({ colorScheme: "dark" });
    await page.goto(path);
    await page.evaluate(() => (document.documentElement.dataset.theme = "dark"));
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: `${SHOTS}/p3-${name}-360-dark.png`, fullPage: true });
  }
});
