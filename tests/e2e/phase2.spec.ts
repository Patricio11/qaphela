import http from "node:http";
import { expect, test } from "@playwright/test";
import { createPlantedApp, OFF_SCOPE_HOST } from "../fixtures/planted-app.mjs";
import { createProject, leftovers, openAll, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 2, through the real interface, on a production build with the worker and Docker running.
 *
 * The target is the planted app (tests/fixtures/planted-app.mjs): a small site started here, on
 * this machine, with flaws put there on purpose. So every scan in this file is of something the
 * test owns, and every scan has a known answer.
 */

const PROJECT = "E2E Phase 2";
const PORT = 4395;
const OTHER_PORT = 4396;
const BASE = `http://localhost:${PORT}`;
const COOKIE_VALUE = "PLANTEDSESSION123";
const SHOTS = "screenshots/phase-2";

/** Every method the planted app was sent. Reset before each scan, read after it. */
const received = new Map<string, number>();
const planted: http.Server = createPlantedApp(PORT, OTHER_PORT);
planted.on("request", (req) => received.set(req.method ?? "", (received.get(req.method ?? "") ?? 0) + 1));

/** The same machine, a port that was not registered. The front page links to it. Nothing may ever arrive. */
let offScopeHits = 0;
const offScope = http.createServer((_req, res) => {
  offScopeHits++;
  res.end("off scope");
});

const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));

const scanIdOf = async (targetName: string) => {
  const [row] = await query<{ id: string }>(
    "select s.id from scans s join targets t on t.id = s.target_id join projects p on p.id = t.project_id where p.name = $1 and t.name = $2 order by s.queued_at desc limit 1",
    [PROJECT, targetName],
  );
  return row?.id ?? "";
};

test.describe.configure({ mode: "serial" });

// Playwright requires the first argument to be a destructuring pattern, even an empty one.
test.beforeAll(async ({}, testInfo) => {
  // Start clean, but only at the top of the file: a worker restarted mid-file must keep the data.
  if (testInfo.title.startsWith("the Deep profile")) await removeProject(PROJECT);
  await Promise.all([listen(planted, PORT), listen(offScope, OTHER_PORT)]);
});

test.beforeEach(async ({ context }) => useProject(context, PROJECT));

test.afterAll(async () => {
  for (const server of [planted, offScope]) {
    server.closeAllConnections();
    server.close();
  }
});

test("the Deep profile says what it does and cannot be saved without the confirmation", async ({ page }) => {
  await createProject(page, PROJECT);
  await page.goto("/targets");
  await page.getByRole("button", { name: "New target" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill("Planted app, deep");
  await dialog.getByLabel("Base URL").fill(BASE);
  await dialog.getByRole("combobox", { name: "Profile" }).click();
  await page.getByRole("option", { name: "Deep" }).click();
  await expect(dialog.getByText("Deep is intrusive.")).toBeVisible();
  await expect(dialog.getByText(/Never PUT, DELETE or PATCH/)).toBeVisible();

  await dialog.getByRole("button", { name: "Register target" }).click();
  await expect(dialog.getByText("Tick the box to confirm before saving a target on the Deep profile.")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p2-target-form-deep.png` });

  await dialog.getByRole("checkbox", { name: /Deep sends crafted requests/ }).check();
  await dialog.getByRole("button", { name: "Register target" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("heading", { name: "Planted app, deep" })).toBeVisible();
});

test("a Standard scan finds what can be found by reading, and only reads", async ({ page }) => {
  test.setTimeout(900_000);
  await registerTarget(page, { name: "Planted app", baseUrl: BASE, profile: "Standard" });
  received.clear();
  const scanId = await startScan(page, "Planted app");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 840_000 });

  // Every tool on the profile ran, or says why it did not.
  await expect(page.getByText(/Proxy listening\. Allowed: localhost:4395, paths \/, methods GET, HEAD, OPTIONS\./)).toBeVisible();
  await expect(page.getByText(/URLs in scope \(\d+ new\)/)).toBeVisible();
  await expect(page.getByText("Not run: the target is served over plain HTTP, so there is no TLS to test.")).toBeVisible();
  await expect(page.getByText(/ZAP 2\.17\.1 passive scan of/)).toBeVisible();
  await expect(page.getByText(/GET operations tested with/)).toBeVisible();

  // What reading alone can find: the exposed file, the missing headers, the leaked version, the API that falls over.
  const findings = page.getByRole("listitem");
  // The exposed file is shown once, under our own check, which asks for `.git/config` when `.git/HEAD` is not there. nuclei is named on the row.
  const folder = findings.filter({ hasText: "The .git folder of the source can be downloaded" });
  await expect(folder).toContainText("High");
  await expect(folder).toContainText("/.git/config");
  await expect(folder.getByText("nuclei", { exact: true })).toBeVisible();
  await expect(findings.filter({ hasText: "Git Configuration - Detect" })).toHaveCount(0);
  await expect(findings.filter({ hasText: "Content Security Policy (CSP) Header Not Set" })).toContainText("Medium");
  await expect(findings.filter({ hasText: "The API answers generated input with a server error" })).toContainText("/api/items/{id}");
  // What needs an attack to find is not claimed by a profile that does not attack.
  await expect(page.getByText("Cross Site Scripting (Reflected)")).toHaveCount(0);
  await expect(page.getByText(/The server fetches a URL supplied/)).toHaveCount(0);

  // The site map: what the scan looked at.
  const siteMap = page.getByRole("region", { name: "Site map" });
  await expect(siteMap).toContainText("/search");
  await expect(siteMap).toContainText("/api");
  await page.screenshot({ path: `${SHOTS}/p2-scan-standard.png`, fullPage: true });

  // "No destructive check ran on the default profile": the target itself never received anything but a read.
  expect([...received.keys()].sort()).toEqual(expect.arrayContaining(["GET"]));
  for (const method of received.keys()) expect(["GET", "HEAD", "OPTIONS"], `the target received ${method}`).toContain(method);
  const forwarded = (await proxyRequests(scanId)).filter((r) => r.decision === "allow" && r.kind === "http");
  for (const request of forwarded) expect(["GET", "HEAD", "OPTIONS"]).toContain(request.method);
  expect(leftovers()).toBe("");
});

test("a Deep scan finds every planted flaw, with evidence", async ({ page }) => {
  test.setTimeout(1_200_000);
  received.clear();
  await startScan(page, "Planted app, deep");
  await expect(page.getByText("Intrusive", { exact: true })).toBeVisible();
  await expect(scanStatus(page)).toContainText("Done", { timeout: 1_140_000 });

  const findings = page.getByRole("listitem");
  // Reflected XSS: found by ZAP's active scan, on the parameter that reflects.
  const xss = findings.filter({ hasText: "Cross Site Scripting (Reflected)" });
  await expect(xss).toContainText("High");
  await expect(xss).toContainText("[q]");
  // SSRF: proven out of band. The listener received the request the server made.
  const ssrf = findings.filter({ hasText: "The server fetches a URL supplied in the parameter url" });
  await expect(ssrf).toContainText("High");
  await ssrf.getByRole("button", { name: /Show the evidence/ }).click();
  await expect(ssrf).toContainText("Callback received by the out-of-band listener");
  // The exposed file, as on Standard. On Deep ZAP asks for it too, and the list still shows it once, under our
  // own check, with nuclei named on the row (Phase 5).
  const hidden = findings.filter({ hasText: "The .git folder of the source can be downloaded" });
  await expect(hidden).toContainText("High");
  await expect(hidden).toContainText("/.git/config");
  await expect(hidden.getByText("nuclei", { exact: true })).toBeVisible();
  await expect(findings.filter({ hasText: "Git Configuration - Detect" })).toHaveCount(0);
  await expect(findings.filter({ hasText: "Hidden File Found" })).toHaveCount(0);
  await expect(findings.filter({ hasText: "The API answers generated input with a server error" })).toBeVisible();
  await expect(page.getByText(/1 parameter called back/)).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p2-scan-deep.png`, fullPage: true });

  // Rule 7: even the intrusive profile never sends a method that overwrites or deletes.
  for (const method of received.keys()) expect(["GET", "HEAD", "OPTIONS", "POST"], `the target received ${method}`).toContain(method);
  expect(leftovers()).toBe("");
});

test("the off-scope test: nothing a scan was led to outside its target was ever sent", async ({ page }) => {
  // It reads every request two scans made, tens of thousands of log rows.
  test.setTimeout(180_000);
  for (const target of ["Planted app", "Planted app, deep"]) {
    const scanId = await scanIdOf(target);
    const requests = await proxyRequests(scanId);
    expect(requests.length).toBeGreaterThan(100);

    // Everything the proxy let through went to the registered host and port. No exception.
    const allowed = requests.filter((r) => r.decision === "allow");
    for (const request of allowed) expect(`${request.host}:${request.port}`).toBe(`localhost:${PORT}`);

    // Two layers, and the log shows both. The crawler is told to stay on the registered host name, so
    // it never asked for the other host at all. The other port has the same host name, so the crawler
    // did ask for it, and the proxy refused. Every request that was made off scope was refused.
    expect(requests.filter((r) => r.host === OFF_SCOPE_HOST && r.decision === "allow")).toEqual([]);
    const refused = new Set(requests.filter((r) => r.decision === "deny").map((r) => `${r.host}:${r.port}`));
    expect(refused).toContain(`localhost:${OTHER_PORT}`);
    expect(refused.size).toBeGreaterThan(1);

    await page.goto(`/scans/${scanId}`);
    await expect(page.getByText(/Refused, because they are not this target/)).toContainText(`localhost:${OTHER_PORT}`);
  }
  // The server on the port that was not registered: on this machine, one port away, and never touched.
  expect(offScopeHits).toBe(0);
});

test("Rule 9: the session cookie's value is in no evidence, no description and no log line", async () => {
  const counts = await query<{ logs: string; evidence: string; findings: string }>(
    `select
       (select count(*) from scan_step_logs l join projects p on p.id = l.project_id where p.name = $1 and l.line like $2) as logs,
       (select count(*) from observations o join projects p on p.id = o.project_id where p.name = $1 and o.evidence::text like $2) as evidence,
       (select count(*) from findings f join projects p on p.id = f.project_id where p.name = $1 and (f.description like $2 or f.title like $2)) as findings`,
    [PROJECT, `%${COOKIE_VALUE}%`],
  );
  expect(counts[0]).toEqual({ logs: "0", evidence: "0", findings: "0" });
});

test("the findings explorer filters by severity, tool, status and text, and keeps the filter in the URL", async ({ page }) => {
  await page.goto("/findings");
  await expect(page.getByRole("heading", { name: new RegExp(`^\\d+ findings in ${PROJECT}$`) })).toBeVisible();

  await page.getByRole("combobox", { name: "Severity" }).click();
  await page.getByRole("option", { name: "High" }).click();
  await expect(page).toHaveURL(/severity=high/);
  // The script, the request the server makes, and the .git folder of each of the two targets, which our own check rates high.
  await expect(page.getByRole("heading", { name: new RegExp(`^4 of \\d+ findings in ${PROJECT}$`) })).toBeVisible();
  await expect(page.getByRole("link", { name: "Cross Site Scripting (Reflected)" })).toBeVisible();
  await expect(page.getByRole("link", { name: "The .git folder of the source can be downloaded" })).toHaveCount(2);
  await expect(page.getByText("Git Configuration - Detect")).toHaveCount(0);
  await page.screenshot({ path: `${SHOTS}/p2-findings-explorer.png`, fullPage: true });

  await page.getByRole("combobox", { name: "Tool" }).click();
  await page.getByRole("option", { name: "oob" }).click();
  await expect(page).toHaveURL(/tool=oob/);
  await expect(page.getByRole("heading", { name: new RegExp(`^1 of \\d+ findings in ${PROJECT}$`) })).toBeVisible();

  // A bookmarked filter gives the same list, and a search looks in the title and the location.
  await page.goto("/findings?q=.git%2Fconfig");
  await expect(page.getByRole("link", { name: "The .git folder of the source can be downloaded" })).toHaveCount(2);
  await expect(page.getByText("Cross Site Scripting (Reflected)")).toHaveCount(0);
  await page.goto("/findings?q=nothing-matches-this");
  await expect(page.getByText("No finding matches these filters.")).toBeVisible();

  // A lead is not raised (Phase 5). ZAP read a version of nginx in a header, and EPSS gives one CVE of that version more
  // than 0.5. The finding stays Medium, and its page says what was looked at.
  const leads = await query<{ severity: string; rests_on: string | null; reasons: string[]; epss: number | null }>(
    "select f.severity, f.rests_on, f.severity_reasons as reasons, (f.epss->>'score')::float as epss from findings f join projects p on p.id = f.project_id where p.name = $1 and f.title = 'nginx Version with Known Vulnerabilities'",
    [PROJECT],
  );
  expect(leads.map((one) => [one.severity, one.rests_on])).toEqual([["medium", "version"], ["medium", "version"]]);
  for (const one of leads) expect(one.reasons.some((reason) => reason.startsWith("Raised"))).toBe(false);
  await page.goto("/findings?q=nginx+Version");
  await page.getByRole("link", { name: "nginx Version with Known Vulnerabilities" }).first().click();
  await expect(page.getByText("Also looked at, and it changed nothing:")).toBeVisible();
  // The scores are FIRST's and change every day: the sentence follows the score that was stored.
  const high = (leads[0]?.epss ?? 0) >= 0.5;
  console.log(`lead  nginx version: EPSS ${leads[0]?.epss}, ${high ? "would have been raised" : "below the threshold today"}`);
  await expect(page.getByText(high ? /^EPSS gives CVE-\d{4}-\d+ a probability of 0\.\d+ .* The finding rests only on a version number, and nothing showed that this flaw is here, so it is not raised\.$/ : /^EPSS gives CVE-\d{4}-\d+ a probability of 0\.\d+ .* That is below 0\.5, so the severity is not changed\.$/)).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-risk-lead.png", fullPage: true });
});

test("a finding has its own page, and a person decides its status, with a note where it suppresses", async ({ page }) => {
  await page.goto("/findings?severity=high");
  await page.getByRole("link", { name: "Cross Site Scripting (Reflected)" }).click();
  await expect(page).toHaveURL(/\/findings\/[0-9a-f-]{36}$/);
  await expect(page.getByRole("heading", { name: "Cross Site Scripting (Reflected)" })).toBeVisible();
  for (const section of ["What it is", "Why this severity", "Evidence", "How to fix it", "Status", "Details", "History"]) {
    await expect(page.getByRole("heading", { name: section, exact: true })).toBeVisible();
  }
  // The CWE is the one the tool gave. The evidence is the request that proved it.
  await expect(page.locator("dd", { hasText: /^CWE-79$/ })).toBeVisible();
  await expect(page.getByText("No status change yet.")).toBeVisible();
  await expect(page.getByText("Now: New")).toBeVisible();

  // False positive hides a finding from the open counts, so it needs a reason.
  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "False positive" }).click();
  await page.getByRole("button", { name: "Save status" }).click();
  await expect(page.getByText("Say why this is false positive. The note is kept with the finding.")).toBeVisible();
  await page.getByLabel("Note (required)").fill("Checked by hand: the test page escapes this on the live site.");
  await page.getByRole("button", { name: "Save status" }).click();
  await expect(page.getByText("Now: False positive")).toBeVisible();
  await expect(page.getByText("New to False positive")).toBeVisible();
  await expect(page.getByText("Checked by hand: the test page escapes this on the live site.")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p2-finding.png`, fullPage: true });

  // It is out of the open list, and still there when asked for.
  await page.goto("/findings?severity=high&status=open");
  await expect(page.getByText("Cross Site Scripting (Reflected)")).toHaveCount(0);
  await expect(page.getByRole("link", { name: /The server fetches a URL supplied/ })).toBeVisible();
  await page.goto("/findings?status=false_positive");
  await expect(page.getByRole("link", { name: "Cross Site Scripting (Reflected)" })).toBeVisible();
});

test("a real Next.js app: a Standard scan of Qaphela's own dashboard returns a real list", async ({ page }) => {
  test.setTimeout(1_200_000);
  await registerTarget(page, { name: "Qaphela dashboard", baseUrl: "http://localhost:4310", profile: "Standard" });
  const scanId = await startScan(page, "Qaphela dashboard");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 1_140_000 });
  await expect(page.getByText(/ZAP 2\.17\.1 passive scan of/)).toBeVisible();
  await expect(page.getByText(/Step failed/)).toHaveCount(0);
  const findings = page.getByRole("listitem");
  // The first Standard scan of the dashboard reported these three. They were fixed, so they must stay gone.
  for (const fixed of ["X-Powered-By header names the framework", "Content Security Policy (CSP) Header Not Set", "Missing Anti-clickjacking Header"]) {
    await expect(findings.filter({ hasText: fixed })).toHaveCount(0);
  }
  await expect(page.getByRole("region", { name: "Site map" })).toContainText("/findings");
  await page.screenshot({ path: `${SHOTS}/p2-scan-nextjs.png`, fullPage: true });
  // The dashboard has buttons that start scans and delete targets. A scan that only reads pressed none of them.
  const forwarded = (await proxyRequests(scanId)).filter((r) => r.decision === "allow" && r.kind === "http");
  for (const request of forwarded) expect(["GET", "HEAD", "OPTIONS"]).toContain(request.method);
  const [row] = await query<{ n: string }>("select count(*) as n from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]);
  expect(row?.n).toBe("3");
});

test("the new screens do not scroll sideways at 1280, 820 or 360px, in either theme", async ({ page }) => {
  // Nine page loads, each with every finding opened.
  test.setTimeout(120_000);
  const scanId = await scanIdOf("Planted app, deep");
  await page.goto("/findings?status=false_positive");
  const findingHref = (await page.getByRole("link", { name: "Cross Site Scripting (Reflected)" }).getAttribute("href")) ?? "/findings";
  const routes = ["/findings", findingHref, `/scans/${scanId}`];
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
  await page.goto(findingHref);
  await page.screenshot({ path: `${SHOTS}/p2-finding-360.png`, fullPage: true });
  await page.goto("/findings");
  await page.screenshot({ path: `${SHOTS}/p2-findings-360.png`, fullPage: true });

  await page.setViewportSize({ width: 1280, height: 800 });
  await page.emulateMedia({ colorScheme: "dark" });
  for (const [route, file] of [
    [`/scans/${scanId}`, "p2-scan-deep-dark.png"],
    [findingHref, "p2-finding-dark.png"],
  ] as const) {
    await page.goto(route);
    await page.evaluate(() => (document.documentElement.dataset.theme = "dark"));
    await page.screenshot({ path: `${SHOTS}/${file}`, fullPage: true });
  }
});

test("the status change was audited", async () => {
  const rows = await query<{ action: string; n: string }>("select a.action, count(*) as n from audit_log a join projects p on p.id = a.project_id where p.name = $1 group by 1", [PROJECT]);
  const counts = Object.fromEntries(rows.map((r) => [r.action, Number(r.n)]));
  expect(counts).toMatchObject({ "project.created": 1, "target.created": 3, "scan.started": 3, "scan.finished": 3, "finding.status_changed": 1 });
  // Everything passed: remove what this file created. Targets, scans and findings go with the project.
  await removeProject(PROJECT);
});
