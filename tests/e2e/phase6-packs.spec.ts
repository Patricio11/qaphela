import http from "node:http";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { PLANTED_GAPS, PLANTED_GENERAL, PLANTED_LARAVEL_GAPS, PLANTED_PACKS, writePackRepo } from "../fixtures/pack-repo.mjs";
import { leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 6, the framework packs of the source rules, through the real interface, with the worker and
 * Docker running.
 *
 * Two projects, each with a planted source folder (tests/fixtures/pack-repo.mjs): one in the form of a
 * Next.js app, one in the form of a Laravel app. Every mistake stands there once, with the safe way
 * beside it.
 *   The first target says nothing of what it is built on, so its pack is picked by the source alone.
 *   The second target answers like a Next.js app, while its source is Laravel: both packs run, the
 *   scan says by which sign each was picked, and the pack that does not fit finds nothing.
 * Then one mistake is repaired, and a retest, which reads the source alone, says so.
 */

const NEXT = "E2E Phase 6 Next.js pack";
const LARAVEL = "E2E Phase 6 Laravel pack";
const PORTS = { next: 4491, laravel: 4492 };
const server = (headers: Record<string, string>) =>
  http.createServer((req, res) => {
    if ((req.url ?? "/").split("?")[0] === "/") return void res.writeHead(200, { "content-type": "text/html", ...headers }).end("<title>Wren</title><h1>Wren</h1>");
    res.writeHead(404, { "content-type": "text/plain", ...headers }).end("Not found");
  });
const plain = server({});
const likeNext = server({ "x-powered-by": "Next.js" });
const repos = { next: "", laravel: "" };

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  repos.next = writePackRepo(mkdtempSync(path.join(tmpdir(), "qaphela-pack-next-")), "nextjs");
  repos.laravel = writePackRepo(mkdtempSync(path.join(tmpdir(), "qaphela-pack-laravel-")), "laravel");
  await new Promise<void>((resolve) => plain.listen(PORTS.next, "127.0.0.1", resolve));
  await new Promise<void>((resolve) => likeNext.listen(PORTS.laravel, "127.0.0.1", resolve));
});
test.afterAll(async () => {
  for (const one of [plain, likeNext]) {
    one.closeAllConnections();
    one.close();
  }
  for (const repo of Object.values(repos)) rmSync(repo, { recursive: true, force: true });
  await removeProject(NEXT);
  await removeProject(LARAVEL);
});

interface Found extends Record<string, unknown> {
  id: string;
  rule: string;
  severity: string;
  confidence: string;
  verification: string;
  location: { kind: string; value: string; line?: number };
}
const foundBy = (scanId: string) =>
  query<Found>("select distinct f.id, o.rule_id as rule, f.severity, f.confidence, f.verification, f.location from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'opengrep' order by o.rule_id", [scanId]);
const said = (found: Found[]) => found.map((one) => `${one.rule.replace("opengrep:", "")} ${one.location.value}:${one.location.line}`).sort();
const planted = (list: { rule: string; file: string; line: number }[]) => list.map((one) => `${one.rule} ${one.file}:${one.line}`).sort();
const packsOf = async (scanId: string) => (await query<{ packs: { pack: string; why: string[]; rules: number; found: number }[] }>("select summary->'packs' as packs from scans where id = $1", [scanId]))[0]?.packs;

async function newProject(page: import("@playwright/test").Page, project: string, repo: string): Promise<void> {
  await removeProject(project);
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(project);
  await dialog.locator("[name=repoPath]").fill(repo);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
}

async function scan(page: import("@playwright/test").Page, port: number): Promise<string> {
  await registerTarget(page, { name: "Wren", baseUrl: `http://localhost:${port}`, profile: "Standard" });
  const scanId = await startScan(page, "Wren");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  expect(leftovers()).toBe("");
  return scanId;
}

test("a Next.js source gets the rules for Next.js, picked by the source alone, and every planted mistake is found", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await newProject(page, NEXT, repos.next);
  await useProject(context, NEXT);
  const scanId = await scan(page, PORTS.next);

  const found = await foundBy(scanId);
  expect(said(found)).toEqual(planted([...PLANTED_PACKS.nextjs, ...PLANTED_GENERAL.nextjs]));
  for (const one of found) expect(one).toMatchObject({ severity: "medium", verification: "unverified" });
  // A rule that only saw that a check is missing, or does not know where a value comes from, is less sure.
  expect(Object.fromEntries(found.map((one) => [one.rule.replace("opengrep:", ""), one.confidence]))).toEqual({
    "next-public-secret": "medium",
    "next-fetch-from-request": "medium",
    "next-html-not-cleaned": "low",
    "next-action-without-check": "low",
    "next-handler-without-check": "low",
  });

  // The scan records which pack ran and why. The Laravel pack did not run.
  expect(await packsOf(scanId)).toEqual([{ pack: "nextjs", label: "Next.js", why: ["package.json names the package next."], rules: 5, found: 5, live: { checks: 1, found: 0 } }]);
  const step = (await query<{ summary: string }>("select summary from scan_steps where scan_id = $1 and tool = 'opengrep'", [scanId]))[0];
  expect(step?.summary).toContain("with Qaphela's own rules for JavaScript, TypeScript and PHP, and with the rules for Next.js: 5 places found.");
  await page.goto(`/scans/${scanId}`);
  await expect(page.getByRole("list", { name: "Framework checks that ran" }).getByRole("listitem")).toHaveText(["The 5 rules for Next.js read the source and reported 5 places. The 1 check for Next.js asked the running target, and none found what they look for. They ran because: package.json names the package next."]);
  await page.screenshot({ path: "screenshots/phase-6/p6-packs-scan.png", fullPage: true });

  // The routes against the middleware: the planted routes that it leaves out, and no other. A route whose
  // check stands in a function of the project that it calls (/api/refunds) is not among them.
  const routesStep = (await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'routes'", [scanId]))[0];
  expect(routesStep?.status, routesStep?.summary).toBe("done");
  expect(routesStep?.summary).toContain("compared with the middleware, which checks the caller and runs for 3 of them.");
  const gaps = (await query<Found>("select distinct f.id, o.rule_id as rule, f.severity, f.confidence, f.verification, f.location from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'routes'", [scanId])).sort((a, b) => a.location.value.localeCompare(b.location.value));
  expect(gaps.map((one) => ({ file: one.location.value, line: one.location.line, confidence: one.confidence, severity: one.severity }))).toEqual(PLANTED_GAPS.map(({ file, line, confidence }) => ({ file, line, confidence, severity: "medium" })));
  // The rule that reads one file reported the same handler. It stands behind the finding that knows the middleware, and the list shows the handler once.
  const handler = found.find((one) => one.rule === "opengrep:next-handler-without-check");
  const behind = await query<{ front: string; about: string }>("select related_finding_id as front, about from finding_links where finding_id = $1 and kind = 'duplicates'", [handler?.id]);
  const orders = gaps.find((one) => one.location.value === "app/api/orders/route.ts");
  expect(behind).toEqual([{ front: orders?.id, about: "a route handler that changes something without a check of the caller" }]);
  await page.goto(`/findings/${orders?.id}`);
  await expect(page.getByText("The middleware checks the caller and does not run for /api/orders: app/api/orders/route.ts").first()).toBeVisible();
  await expect(page.getByText(/middleware\.ts checks who the caller is, and runs at: \/dashboard, \/dashboard\/settings and below, \/api\/admin and below\./).first()).toBeVisible();
  await expect(page.getByText("export async function DELETE").first()).toBeVisible();
  await expect(page.getByText(/compared the routes of the project's source with the middleware that runs before them/).first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-6/p6-middleware-gap.png", fullPage: true });

  // The page of a finding shows the code, says that the rule is of a pack, and what the rule cannot see.
  const action = found.find((one) => one.rule === "opengrep:next-action-without-check");
  await page.goto(`/findings/${action?.id}`);
  await expect(page.getByText("A server action changes something, and no check of who calls it stands in the action: app/orders/actions.ts").first()).toBeVisible();
  await expect(page.getByText("db.orders.update(").first()).toBeVisible();
  await expect(page.getByText(/It is one of the rules for Next\.js, which ran because the scan saw that the project is built on it\./)).toBeVisible();
  await expect(page.getByText(/A check in a function that the action calls is not seen/).first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-6/p6-pack-finding.png", fullPage: true });
});

test("a retest of a finding of a pack reads the source alone, and says when the mistake is gone", async ({ page, context }) => {
  test.setTimeout(15 * 60_000);
  await useProject(context, NEXT);
  const [last] = await query<{ id: string }>("select s.id from scans s join projects p on p.id = s.project_id where p.name = $1 and s.kind = 'scan' order by s.queued_at desc limit 1", [NEXT]);
  const finding = (await foundBy(last?.id ?? "")).find((one) => one.rule === "opengrep:next-action-without-check");
  const panel = page.getByRole("region", { name: "Retest", exact: true });
  const retest = async () => {
    await page.goto(`/findings/${finding?.id}`);
    await panel.getByRole("button", { name: "Test this finding again" }).click();
    await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
    await expect(scanStatus(page)).toContainText("Done", { timeout: 5 * 60_000 });
  };
  await retest();
  await page.goto(`/findings/${finding?.id}`);
  await expect(panel.getByRole("listitem").first()).toContainText("Seen again: the finding is still there.");

  copyFileSync(path.join(repos.next, "app/orders/actions-safe.ts"), path.join(repos.next, "app/orders/actions.ts"));
  await retest();
  await page.goto(`/findings/${finding?.id}`);
  await expect(panel.getByRole("listitem").first()).toContainText("Looked for and not seen. Whether it is fixed is for a person to say.");
  expect(leftovers()).toBe("");
});

test("a Laravel source behind a target that answers like Next.js gets both packs, each with its sign, and only the one that fits finds something", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await newProject(page, LARAVEL, repos.laravel);
  await useProject(context, LARAVEL);
  const scanId = await scan(page, PORTS.laravel);

  const found = await foundBy(scanId);
  expect(said(found)).toEqual(planted([...PLANTED_PACKS.laravel, ...PLANTED_GENERAL.laravel]));
  // The general rule followed a value of the request to the query: High. The pack's rule for raw queries left that line to it.
  expect(found.find((one) => one.rule === "opengrep:php-sql-from-request")).toMatchObject({ severity: "high", confidence: "medium" });
  expect(found.find((one) => one.rule === "opengrep:laravel-raw-query-joined")).toMatchObject({ severity: "medium", confidence: "low" });

  const packs = await packsOf(scanId);
  expect(packs?.map((one) => [one.pack, one.rules, one.found])).toEqual([
    ["nextjs", 5, 0],
    ["laravel", 6, 6],
  ]);
  // Two signs, both of the running target: httpx reads the header too.
  expect(packs?.[0]?.why).toEqual(["httpx named Next.js on the running target.", "The running target answers with the header x-powered-by: Next.js."]);
  expect(packs?.[1]?.why).toEqual(["composer.json names the package laravel/framework.", "The source has artisan and bootstrap/app.php."]);
  const log = (await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool = 'opengrep'", [scanId])).map((one) => one.line).join("\n");
  expect(log).toContain("The rules for Next.js run too: httpx named Next.js on the running target. The running target answers with the header x-powered-by: Next.js. The source folder shows no sign of it, so it may be another application than the one that runs.");
  await page.goto(`/scans/${scanId}`);
  await expect(page.getByRole("list", { name: "Framework checks that ran" }).getByRole("listitem")).toHaveText([/^The 5 rules for Next\.js read the source and reported nothing\./, /^The 6 rules for Laravel read the source and reported 6 places\./]);

  // The routes of Laravel against the middleware that each carries: the planted routes outside the group, and no other.
  const routesStep = (await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'routes'", [scanId]))[0];
  expect(routesStep?.status, routesStep?.summary).toBe("done");
  expect(routesStep?.summary).toContain("9 routes of Laravel read with the middleware of each. 3 carry middleware that checks the caller. Of the 6 that do not, 3 are reported");
  const gaps = (await query<Found>("select distinct f.id, o.rule_id as rule, f.severity, f.confidence, f.verification, f.location from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'routes'", [scanId])).sort((a, b) => a.location.value.localeCompare(b.location.value) || (a.location.line ?? 0) - (b.location.line ?? 0));
  expect(gaps.map((one) => ({ file: one.location.value, line: one.location.line, confidence: one.confidence, severity: one.severity, rule: one.rule }))).toEqual(PLANTED_LARAVEL_GAPS.map(({ file, line, confidence }) => ({ file, line, confidence, severity: "medium", rule: "routes:laravel-route-without-auth" })));
  await page.goto(`/findings/${gaps[0]?.id}`);
  await expect(page.getByText("No middleware checks the caller for /invoices/{invoice}: app/Http/Controllers/InvoiceController.php").first()).toBeVisible();
  await expect(page.getByText(/check who the caller is with middleware: auth, verified\. The route \/invoices\/\{invoice\}, written in routes\/web\.php/).first()).toBeVisible();
  await expect(page.getByText("public function destroy").first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-6/p6-laravel-gap.png", fullPage: true });

  const blade = found.find((one) => one.rule === "opengrep:laravel-blade-not-escaped");
  await page.goto(`/findings/${blade?.id}`);
  await expect(page.getByText("{!! $note->body !!}").first()).toBeVisible();
  await expect(page.getByText(/It is one of the rules for Laravel/)).toBeVisible();
});
