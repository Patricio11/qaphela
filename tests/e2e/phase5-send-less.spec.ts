import http from "node:http";
import { expect, test } from "@playwright/test";
import { createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, "Send less", through the real interface, with the worker and Docker running. Two small
 * applications: one that says it is Express, and one whose pages and headers are those of WordPress.
 * A Standard scan asks only the second for the paths of WordPress. A third scan is given a budget
 * that is too small, and has to stop sending when it is used up and say so.
 */

const PROJECT = "E2E Phase 5 send less";

function createApp(wordpress: boolean) {
  const asked: string[] = [];
  const server = http.createServer((req, res) => {
    const path = req.url ?? "/";
    asked.push(`${req.method} ${path}`);
    const headers: Record<string, string> = wordpress ? { link: `<http://${req.headers.host}/wp-json/>; rel="https://api.w.org/"` } : { "x-powered-by": "Express" };
    const page = (body: string) => res.writeHead(200, { "content-type": "text/html; charset=utf-8", ...headers }).end(`<!doctype html><html><head><title>Shop</title></head><body>${body}</body></html>`);
    if (path === "/") return page(`<h1>Shop</h1><a href="/about">About</a> <a href="/products">Products</a>${wordpress ? ' <a href="/wp-content/uploads/list.html">Files</a>' : ""}`);
    if (path === "/about") return page("<p>About this shop.</p>");
    if (path === "/products") return page(Array.from({ length: 40 }, (_, n) => `<a href="/products/${n}">Product ${n}</a>`).join(" "));
    if (/^\/products\/\d+$/.test(path)) return page("<p>A product.</p>");
    if (wordpress && path === "/wp-content/uploads/list.html") return page("<p>Nothing here.</p>");
    res.writeHead(404, { "content-type": "text/plain", ...headers }).end("Not found");
  });
  return { server, asked };
}

const express = createApp(false);
const blog = createApp(true);
const small = createApp(false);
const apps = [
  { app: express, port: 4451 },
  { app: blog, port: 4452 },
  { app: small, port: 4453 },
];

test.describe.configure({ mode: "serial" });
test.beforeAll(async ({ browser }) => {
  for (const { app, port } of apps) await new Promise<void>((resolve) => app.server.listen(port, "127.0.0.1", resolve));
  await removeProject(PROJECT);
  const page = await browser.newPage();
  await createProject(page, PROJECT);
  await page.close();
});
test.afterAll(() => {
  for (const { app } of apps) {
    app.server.closeAllConnections();
    app.server.close();
  }
});

const stepsOf = (scanId: string) => query<{ tool: string; status: string; summary: string | null; position: number }>("select tool, status, summary, position from scan_steps where scan_id = $1 order by position", [scanId]);
const logOf = async (scanId: string, tool: string) =>
  (await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool = $2 order by l.id", [scanId, tool])).map((row) => row.line).join("\n");
const ofWordPress = (asked: string[]) => asked.filter((one) => /\/wp-(content|includes|admin|json)\b|\/wp-login\.php|\/xmlrpc\.php/.test(one));

test("a Standard scan asks an Express app for no paths of WordPress, and an application that shows WordPress for all of them", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Express shop", baseUrl: "http://localhost:4451", profile: "Standard" });
  await registerTarget(page, { name: "Blog", baseUrl: "http://localhost:4452", profile: "Standard" });

  const plain = await startScan(page, "Express shop");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 15 * 60_000 });
  const [nuclei] = (await stepsOf(plain)).filter((step) => step.tool === "nuclei");
  expect(nuclei?.status).toBe("done");
  expect(nuclei?.summary).toMatch(/ \d+ templates about WordPress, Drupal, Joomla, Adobe Experience Manager, SharePoint did not run, because the scan saw no sign of them\./);
  expect(await logOf(plain, "nuclei")).toMatch(/Chosen by technology: \d+ templates did not run, because neither httpx nor the crawl saw a sign of what they are about: WordPress \(\d+\), Drupal \(\d+\), Joomla \(\d+\), Adobe Experience Manager \(\d+\), SharePoint \(\d+\)\. The target was not checked for what they look for\./);

  const shown = await startScan(page, "Blog");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 15 * 60_000 });
  const [second] = (await stepsOf(shown)).filter((step) => step.tool === "nuclei");
  expect(second?.status).toBe("done");
  expect(second?.summary).toMatch(/ \d+ templates about Drupal, Joomla, Adobe Experience Manager, SharePoint did not run, because the scan saw no sign of them\./);
  expect(await logOf(shown, "nuclei")).toMatch(/\d+ templates about WordPress run, because the scan saw a sign of it: (httpx named WordPress|the header link|the address \/wp-)/);

  // What each application was asked. The blog was asked for the paths of WordPress, the Express app was not.
  const [plainAsked, blogAsked] = [ofWordPress(express.asked), ofWordPress(blog.asked)];
  console.log(`Paths of WordPress asked for: ${plainAsked.length} on the Express app, ${blogAsked.length} on the blog. Requests in all: ${express.asked.length} and ${blog.asked.length}.`);
  expect(blogAsked.length).toBeGreaterThan(plainAsked.length + 50);
  expect(blog.asked.length).toBeGreaterThan(express.asked.length);

  // Neither came near its budget, and the scan page says what the budget was.
  for (const id of [plain, shown]) {
    const [row] = await query<{ budget: { limit: number; refused: number } }>("select summary->'egress'->'budget' as budget from scans where id = $1", [id]);
    expect(row?.budget).toEqual({ limit: 12000, refused: 0 });
  }
  await page.goto(`/scans/${plain}`);
  await expect(page.getByText(/Most the scan might send: 12,000/)).toBeVisible();
  await expect(page.getByRole("region", { name: "Request budget reached" })).toHaveCount(0);
  expect(leftovers()).toBe("");
});

test("a scan stops sending when its budget is used up, ends as done, and says what it did not check", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Small budget", baseUrl: "http://localhost:4453", profile: "Standard", budget: "400" });
  const [target] = await query<{ request_budget: number }>("select request_budget from targets where name = 'Small budget' order by created_at desc limit 1");
  expect(target?.request_budget).toBe(400);

  const scanId = await startScan(page, "Small budget");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 15 * 60_000 });
  expect(leftovers()).toBe("");

  // The target was sent no more than the budget, and the proxy refused the rest as itself.
  const requests = await proxyRequests(scanId);
  const allowed = requests.filter((one) => one.decision === "allow");
  expect(allowed.length).toBe(400);
  expect(small.asked.length).toBeLessThanOrEqual(400);
  expect(small.asked.length).toBeGreaterThan(350);
  const over = requests.filter((one) => one.decision === "deny" && one.reason?.startsWith("request budget used up:"));
  expect(over.length).toBeGreaterThan(0);
  // An allowed request is written down when its answer came, so the log's order says nothing here. The two counts above do.

  const [row] = await query<{ status: string; error: string | null; budget: { limit: number; refused: number } }>("select status, error, summary->'egress'->'budget' as budget from scans where id = $1", [scanId]);
  expect([row?.status, row?.error]).toEqual(["done", null]);
  expect(row?.budget).toEqual({ limit: 400, refused: over.length });

  // The step that met the limit ended, and every later step that sends to the target was not started.
  const steps = await stepsOf(scanId);
  const notRun = steps.filter((step) => step.summary === "Not run: the scan had sent the 400 requests it may send to this target. The target was not checked for what this step looks for.");
  expect(notRun.length).toBeGreaterThan(0);
  for (const step of notRun) expect(step.status).toBe("skipped");
  const first = Math.min(...notRun.map((step) => step.position));
  const later = steps.filter((step) => step.position > first && step.status !== "skipped");
  expect(later.map((step) => step.tool).filter((tool) => !["syft", "trivy", "osv-scanner", "gitleaks", "exposure"].includes(tool))).toEqual([]);

  await page.goto(`/scans/${scanId}`);
  const panel = page.getByRole("region", { name: "Request budget reached" });
  await expect(panel).toContainText("This scan sent the 400 requests it may send to this target");
  await expect(panel).toContainText("a finding that is missing below was not shown to be fixed");
  await page.screenshot({ path: "screenshots/phase-5/p5-budget-reached.png", fullPage: true });

  // The form shows the limit that was saved.
  await page.goto("/targets");
  await page.getByRole("button", { name: "Edit target Small budget" }).click();
  await expect(page.getByRole("dialog").getByLabel("Most requests in one scan (optional)")).toHaveValue("400");
});
