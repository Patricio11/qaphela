import { execFileSync } from "node:child_process";
import http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { Client } from "pg";
import { proxyRequests, useProject } from "./helpers";

/**
 * Phase 1, through the real interface, on a production build with the worker and Docker running.
 * The targets are small servers started here, on this machine, so every scan in this file is of
 * something the test owns.
 */

try {
  process.loadEnvFile(".env");
} catch {
  // DATABASE_URL must already be set.
}

// A fixed name: Playwright starts a new worker process after a failure, so nothing here may depend on the process.
const PROJECT = "E2E Phase 1";

async function removeProject() {
  const db = new Client({ connectionString: process.env.DATABASE_URL });
  await db.connect();
  await db.query("delete from projects where name = $1", [PROJECT]);
  await db.end();
}
const SECRET = "SECRETVALUE123";

// A shop that leaks its server version, names its framework, and sets a session cookie.
const shop = http.createServer((req, res) => {
  if (new URL(req.url ?? "/", "http://localhost").pathname === "/old") return void res.writeHead(302, { location: "/" }).end();
  res.writeHead(200, { "content-type": "text/html", server: "nginx/1.18.0", "x-powered-by": "Express", "set-cookie": `sid=${SECRET}; Path=/` });
  res.end("<html><head><title>Fixture shop</title></head><body>hi</body></html>");
});
// A site whose front page redirects to a host that is not registered.
const redirector = http.createServer((_req, res) => void res.writeHead(302, { location: "http://example.com/elsewhere" }).end());
// A site that never answers in time, so a scan of it is still running when Cancel is pressed.
const slow = http.createServer(() => {});

const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, resolve));

test.describe.configure({ mode: "serial" });

// Playwright requires the first argument to be a destructuring pattern, even an empty one.
test.beforeAll(async ({}, testInfo) => {
  // Start clean, but only at the top of the file: a worker restarted mid-file must keep the data.
  if (testInfo.title.startsWith("create a project")) await removeProject();
  await Promise.all([listen(shop, 4390), listen(redirector, 4391), listen(slow, 4392)]);
});

test.beforeEach(async ({ context }) => useProject(context, PROJECT));

test.afterAll(async () => {
  for (const server of [shop, redirector, slow]) {
    server.closeAllConnections();
    server.close();
  }
});

async function registerTarget(page: Page, target: { name: string; baseUrl: string; paths?: string }) {
  await page.goto("/targets");
  await page.getByRole("button", { name: "New target" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(target.name);
  await dialog.getByLabel("Base URL").fill(target.baseUrl);
  if (target.paths) await dialog.getByLabel("Path scope (optional)").fill(target.paths);
  // Recon: the Phase 1 pipeline (probe, then map). The scanning profiles are proven in phase2.spec.ts.
  await dialog.getByRole("combobox", { name: "Profile" }).click();
  await page.getByRole("option", { name: "Recon" }).click();
  await dialog.getByRole("button", { name: "Register target" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("heading", { name: target.name })).toBeVisible();
}

async function scan(page: Page, name: string) {
  await page.goto("/targets");
  await page.getByRole("button", { name: `Scan ${name}` }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  await expect(page.getByRole("heading", { name: `Scan of ${name}`, level: 1 })).toBeVisible();
}

const scanStatus = (page: Page) => page.getByRole("status").filter({ hasText: "Queued" });
/** Open every collapsed section whose toggle matches. A toggle renames itself once open, so re-query each time. */
async function openAll(page: Page, name: RegExp) {
  const closed = page.getByRole("button", { name });
  while ((await closed.count()) > 0) await closed.first().click();
}

const leftovers = () => execFileSync("docker", ["ps", "-a", "--filter", "label=qaphela.scan", "-q"], { encoding: "utf8" }).trim();

test("create a project; it becomes the current one", async ({ page }) => {
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog.getByText("Give the project a name.")).toBeVisible();
  await dialog.getByLabel("Repo path (optional)").fill("C:\\no\\such\\folder\\anywhere");
  await dialog.getByLabel("Name").fill(PROJECT);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog.getByText("That folder does not exist on this machine.")).toBeVisible();
  await dialog.getByLabel("Repo path (optional)").fill("");
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("row", { name: new RegExp(PROJECT) })).toContainText("Current");
  await expect(page.getByRole("navigation", { name: "Main" }).first()).toContainText(PROJECT);
  await page.screenshot({ path: "screenshots/phase-1/p1-projects.png", fullPage: true });
});

test("the target form explains scope and refuses a bad URL", async ({ page }) => {
  await page.goto("/targets");
  await expect(page.getByText("No targets yet.")).toBeVisible();
  await page.getByRole("button", { name: "New target" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill("Bad");
  await dialog.getByLabel("Base URL").fill("localhost:4390");
  await dialog.getByRole("button", { name: "Register target" }).click();
  await expect(dialog.getByText(/must start with http/)).toBeVisible();
  await dialog.getByLabel("Base URL").fill("http://admin:pw@localhost:4390");
  await dialog.getByRole("button", { name: "Register target" }).click();
  await expect(dialog.getByText(/Do not put a username or password in the URL/)).toBeVisible();
  await dialog.getByRole("combobox", { name: "Profile" }).click();
  await expect(page.getByRole("option")).toHaveText(["Recon", "Standard", "Deep"]);
  await page.keyboard.press("Escape");
  await page.screenshot({ path: "screenshots/phase-1/p1-target-form.png" });
  await page.keyboard.press("Escape");
});

test("register a target, scan it, watch the steps, read the findings", async ({ page }) => {
  test.setTimeout(120_000);
  await registerTarget(page, { name: "Fixture shop", baseUrl: "http://localhost:4390/old", paths: "/" });
  await expect(page.getByText("localhost:4390 under /")).toBeVisible();
  await expect(page.getByText("Never scanned")).toBeVisible();

  await scan(page, "Fixture shop");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 90_000 });
  await expect(page.getByText(/answered 200\. 3 observation\(s\): 3 new finding\(s\), 0 seen before\./)).toBeVisible();
  await expect(page.getByText("8 new, 0 seen before, from 8 observation(s).")).toBeVisible();
  await expect(page.getByText("First seen in this scan")).toHaveCount(8);
  // Since Phase 3C, Recon also reads the headers of the answers. All five are missing from the shop's front page.
  for (const title of ["Content Security Policy (CSP) Header Not Set", "Missing Anti-clickjacking Header", "X-Content-Type-Options Header Missing", "Cookie No HttpOnly Flag", "Cookie without SameSite Attribute"]) {
    await expect(page.getByRole("listitem").filter({ hasText: title })).toContainText(/GET http:\/\/localhost:4390\/(?!old)/);
  }

  // The scan started at /old, followed the same-host redirect, and reports the page it landed on.
  const row = page.getByRole("listitem").filter({ hasText: "Server header discloses the exact software version" });
  await expect(row).toContainText("GET http://localhost:4390/ [server]");
  await expect(row).toContainText("Low");
  await row.getByRole("button", { name: /Show the evidence/ }).click();
  await expect(row).toContainText("server: nginx/1.18.0");
  await expect(row).toContainText("set-cookie: sid=****; Path=/");
  await expect(row).toContainText("server_tokens off");

  // Rule 9: the cookie value is in no evidence and no log line on the page.
  await openAll(page, /Show the log for/);
  await expect(page.getByRole("log").first()).toBeVisible();
  expect(await page.content()).not.toContain(SECRET);

  // The crawl runs a real browser, and the browser's own background calls are refused like anything else off scope.
  await expect(page.getByText(/allowed by the egress proxy, [\d,]+ refused/)).toBeVisible();
  await expect(page.getByText("projectdiscovery/httpx:v1.7.1")).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-1/p1-scan-done.png", fullPage: true });
});

test("scanning again makes a second scan and the same findings, not duplicates", async ({ page }) => {
  test.setTimeout(120_000);
  await scan(page, "Fixture shop");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 90_000 });
  await expect(page.getByText("0 new, 8 seen before, from 8 observation(s).")).toBeVisible();
  await expect(page.getByText("Seen before", { exact: true })).toHaveCount(8);

  await page.goto("/findings");
  await expect(page.getByRole("heading", { name: `8 findings in ${PROJECT}` })).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-1/p1-findings.png", fullPage: true });

  await page.goto("/scans");
  await expect(page.getByRole("row", { name: /Fixture shop/ })).toHaveCount(2);
  await page.screenshot({ path: "screenshots/phase-1/p1-scans.png", fullPage: true });

  await page.goto("/targets");
  const card = page.getByRole("region", { name: "Fixture shop" });
  await expect(card).toContainText("Low");
  await expect(card).toContainText("Info");
  await page.screenshot({ path: "screenshots/phase-1/p1-targets.png", fullPage: true });
  await page.goto("/");
  await page.screenshot({ path: "screenshots/phase-1/p1-dashboard.png", fullPage: true });
});

test("a target that redirects off scope: nothing is sent to the other host", async ({ page }) => {
  test.setTimeout(120_000);
  await registerTarget(page, { name: "Redirector", baseUrl: "http://localhost:4391" });
  await scan(page, "Redirector");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 90_000 });
  await expect(page.getByText("This scan observed nothing to report.", { exact: false })).toBeVisible();
  // Every request the proxy let through went to the registered host. The crawler asked for example.com and was refused.
  const requests = await proxyRequests(page.url().split("/").pop() ?? "");
  const allowed = requests.filter((r) => r.decision === "allow");
  expect(allowed.length).toBeGreaterThan(0);
  for (const request of allowed) expect(`${request.host}:${request.port}`).toBe("localhost:4391");
  expect(requests.filter((r) => r.decision === "deny").map((r) => r.host)).toContain("example.com");
  await expect(page.getByText(/Refused, because they are not this target/)).toContainText("example.com:80");
});

test("cancelling a running scan stops its containers", async ({ page }) => {
  test.setTimeout(120_000);
  await registerTarget(page, { name: "Slow site", baseUrl: "http://localhost:4392" });
  await scan(page, "Slow site");
  await expect(scanStatus(page)).toContainText("Running", { timeout: 60_000 });
  await page.getByRole("button", { name: "Cancel scan" }).click();
  await expect(scanStatus(page)).toContainText("Cancelled", { timeout: 60_000 });
  await expect(page.getByRole("button", { name: /Cancel/ })).toBeHidden();
  expect(leftovers()).toBe("");
  await page.screenshot({ path: "screenshots/phase-1/p1-scan-cancelled.png", fullPage: true });
});

test("a target that is not running fails with a sentence that says what to do", async ({ page }) => {
  test.setTimeout(120_000);
  await registerTarget(page, { name: "Nothing here", baseUrl: "http://localhost:4399" });
  await scan(page, "Nothing here");
  await expect(scanStatus(page)).toContainText("Failed", { timeout: 90_000 });
  await expect(page.getByText(/The target did not answer at http:\/\/localhost:4399\/\. Check that it is running/).first()).toBeVisible();
  expect(leftovers()).toBe("");
  await page.screenshot({ path: "screenshots/phase-1/p1-scan-failed.png", fullPage: true });
});

test("a real Next.js app: Qaphela scans its own dashboard", async ({ page }) => {
  // A real app has real pages: the two crawl passes take a few minutes between them.
  test.setTimeout(480_000);
  await registerTarget(page, { name: "Qaphela dashboard", baseUrl: "http://localhost:4310" });
  await scan(page, "Qaphela dashboard");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 420_000 });
  // The first scan of the dashboard found this header. It was switched off, so a scan must no longer report it.
  await expect(page.getByRole("region", { name: "Site map" })).toContainText("/targets");
  await expect(page.getByRole("listitem").filter({ hasText: "X-Powered-By header names the framework" })).toHaveCount(0);
  await page.screenshot({ path: "screenshots/phase-1/p1-scan-nextjs.png", fullPage: true });
});

test("no screen with data on it scrolls sideways at 1280, 820 or 360px", async ({ page }) => {
  await page.goto("/scans");
  const scanHref = await page.getByRole("row", { name: /Fixture shop/ }).first().getByRole("link").getAttribute("href");
  const routes = ["/", "/projects", "/targets", "/scans", scanHref ?? "/scans", "/findings"];
  for (const width of [1280, 820, 360]) {
    await page.setViewportSize({ width, height: 800 });
    for (const route of routes) {
      await page.goto(route);
      await expect(page.locator("h1")).toBeVisible();
      await openAll(page, /Show the evidence/);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `${route} at ${width}px`).toBeLessThanOrEqual(0);
    }
  }
  await page.setViewportSize({ width: 360, height: 740 });
  await page.goto(scanHref ?? "/scans");
  await page.screenshot({ path: "screenshots/phase-1/p1-scan-360.png", fullPage: true });
  await page.emulateMedia({ colorScheme: "dark" });
  await page.evaluate(() => (document.documentElement.dataset.theme = "dark"));
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/findings");
  await page.evaluate(() => (document.documentElement.dataset.theme = "dark"));
  await page.getByRole("button", { name: /Show the evidence for: Server header/ }).click();
  await page.screenshot({ path: "screenshots/phase-1/p1-findings-dark.png", fullPage: true });
});

test("edit a target, then remove it with its scans and findings", async ({ page }) => {
  await page.goto("/targets");
  await page.getByRole("button", { name: "Edit target Redirector" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill("Redirector renamed");
  await dialog.getByRole("button", { name: "Save target" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("heading", { name: "Redirector renamed" })).toBeVisible();

  await page.getByRole("button", { name: "Remove target Redirector renamed" }).click();
  await expect(page.getByRole("dialog")).toContainText("This also deletes the target's scans and findings.");
  await page.getByRole("dialog").getByRole("button", { name: "Remove target" }).click();
  await expect(page.getByRole("heading", { name: "Redirector renamed" })).toBeHidden();
  await page.goto("/scans");
  await expect(page.getByRole("row", { name: /Redirector/ })).toHaveCount(0);
});

test("every action that matters was audited", async () => {
  const db = new Client({ connectionString: process.env.DATABASE_URL });
  await db.connect();
  const { rows } = await db.query<{ action: string; n: string }>(
    "select a.action, count(*) as n from audit_log a join projects p on p.id = a.project_id where p.name = $1 group by 1",
    [PROJECT],
  );
  await db.end();
  const counts = Object.fromEntries(rows.map((r) => [r.action, Number(r.n)]));
  expect(counts).toMatchObject({
    "project.created": 1,
    "target.created": 5,
    "target.updated": 1,
    "target.removed": 1,
    "scan.started": 6,
    "scan.finished": 4,
    "scan.failed": 1,
    "scan.cancelled": 1,
    "scan.stopped": 1,
  });
  // Everything passed: remove what this file created. Targets, scans and findings go with the project.
  await removeProject();
});
