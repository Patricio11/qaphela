import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import http from "node:http";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 4A, secrets, through the real interface, with the worker and Docker running.
 *
 * Every key here is made up when the test starts, so none lies in this repository. The source folder
 * has a history: the first commit wrote a key into a file, the second took it out again. The target
 * sends a script with a key in it, and on the second scan it does not any more.
 */

const WITH = "E2E Phase 4A secrets";
const WITHOUT = "E2E Phase 4A secrets no source";
const PORT = 4432;
const made = (prefix: string, length: number) => prefix + randomBytes(length).toString("hex").slice(0, length);
/** Three made-up keys in the form of a payment provider's secret key, and one in the form of a public one. */
const KEYS = { history: made("sk_live_", 30), vendor: made("sk_live_", 30), script: made("sk_live_", 30), publishable: made("pk_live_", 30) };

let leaking = true;
const opened: string[] = [];
const app = http.createServer((req, res) => {
  opened.push(`${req.method} ${req.url}`);
  const url = (req.url ?? "/").split("?")[0];
  if (url === "/assets/app.js") return void res.writeHead(200, { "content-type": "application/javascript" }).end(`const pay = { publishable: "${KEYS.publishable}"${leaking ? `, k: "${KEYS.script}"` : ""} };\nconsole.log(pay.publishable);\n`);
  if (url === "/assets/clean.js") return void res.writeHead(200, { "content-type": "application/javascript" }).end('console.log("Quay");\n');
  if (url === "/") return void res.writeHead(200, { "content-type": "text/html" }).end('<title>Quay</title><h1>Quay</h1><script src="/assets/app.js"></script><script src="/assets/clean.js"></script>');
  res.writeHead(404, { "content-type": "text/plain" }).end("Not found");
});
let repo = "";
let firstCommit = "";

const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", ...args], { cwd: repo, encoding: "utf8" }).trim();
const write = (name: string, text: string) => {
  mkdirSync(path.dirname(path.join(repo, name)), { recursive: true });
  writeFileSync(path.join(repo, name), text);
};

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  repo = mkdtempSync(path.join(tmpdir(), "qaphela-secrets-"));
  git("init", "-q", ".");
  write("config/payment.php", `<?php\nreturn [\n    'secret' => '${KEYS.history}',\n];\n`);
  // Other people's code: a key in it is not the project's.
  write("vendor/acme/sdk/example.php", `<?php\n$key = '${KEYS.vendor}';\n`);
  write("index.php", "<?php\necho 'Quay';\n");
  git("add", "-A");
  git("commit", "-q", "-m", "first");
  firstCommit = git("rev-parse", "HEAD");
  write("config/payment.php", "<?php\nreturn [\n    'secret' => getenv('PAYMENT_SECRET'),\n];\n");
  git("add", "-A");
  git("commit", "-q", "-m", "second");
  await new Promise<void>((resolve) => app.listen(PORT, "127.0.0.1", resolve));
});
test.afterAll(() => {
  app.closeAllConnections();
  app.close();
  rmSync(repo, { recursive: true, force: true });
});

const stepsOf = (scanId: string) => query<{ tool: string; status: string; summary: string }>("select tool, status, summary from scan_steps where scan_id = $1 and tool like 'gitleaks%' order by position", [scanId]);
const secretsOf = (scanId: string) =>
  query<{ title: string; severity: string; confidence: string; location: { kind: string; value: string; line?: number }; description: string }>(
    "select distinct f.title, f.severity, f.confidence, f.location, f.description from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'gitleaks' order by f.title",
    [scanId],
  );

/** No table of the scan may hold a key, whole or in part. */
async function nowhere(scanId: string): Promise<void> {
  // The public key is no secret, and may be in the recorded answer of the script.
  for (const key of [KEYS.history, KEYS.vendor, KEYS.script]) {
    const part = `%${key.slice(8, 28)}%`;
    const rows = await query<{ n: string }>(
      // Every column of every row the scan wrote, as text.
      `select (select count(*) from findings t where t.last_seen_scan_id = $1 and t::text like $2)
            + (select count(*) from observations t where t.scan_id = $1 and t::text like $2)
            + (select count(*) from scan_step_logs t where t.scan_id = $1 and t::text like $2)
            + (select count(*) from scan_steps t where t.scan_id = $1 and t::text like $2)
            + (select count(*) from scan_urls t where t.scan_id = $1 and t::text like $2)
            + (select count(*) from scans t where t.id = $1 and t::text like $2)
            + (select count(*) from exchanges t where t.scan_id = $1 and t::text like $2) as n`,
      [scanId, part],
    );
    expect(Number(rows[0]?.n), key.slice(0, 8)).toBe(0);
  }
}

test("a Standard scan finds the key in the history and the key in the script, and keeps neither", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await removeProject(WITH);
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(WITH);
  await dialog.locator("[name=repoPath]").fill(repo);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await useProject(context, WITH);
  await registerTarget(page, { name: "Quay", baseUrl: `http://localhost:${PORT}`, profile: "Standard" });

  const id = await startScan(page, "Quay");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  expect(leftovers()).toBe("");

  const steps = await stepsOf(id);
  expect(steps, JSON.stringify(steps)).toEqual([
    { tool: "gitleaks", status: "done", summary: "Read every commit of the source for secrets: 1 place found. No value was read or tried. 1 observation(s): 1 new finding(s), 0 seen before." },
    { tool: "gitleaks-scripts", status: "done", summary: "Fetched 2 scripts that the target sends to a browser, with 2 reads, and looked for secrets: 1 place found. No value was read or tried. 1 observation(s): 1 new finding(s), 0 seen before." },
  ]);

  const found = await secretsOf(id);
  expect(found.map((one) => [one.title, one.severity, one.confidence, one.location])).toEqual([
    ["Secret in a script sent to the browser: stripe-access-token", "high", "medium", { kind: "url", value: `http://localhost:${PORT}/assets/app.js`, method: "GET" }],
    ["Secret in the source: stripe-access-token in config/payment.php", "high", "medium", { kind: "file", value: "config/payment.php", line: 3 }],
  ]);
  // The key is not in the file any more. The commit that wrote it is named.
  expect(found[1]?.description).toContain(`by commit ${firstCommit.slice(0, 12)} of `);
  // Nothing of other people's code, and the public key is no secret.
  expect(JSON.stringify(found)).not.toContain("vendor");

  await nowhere(id);
  const log = (await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool like 'gitleaks%'", [id])).map((one) => one.line).join("\n");
  expect(log).toContain("The source folder has a git history. Every commit is read, not only the files as they are today.");
  expect(log).toContain("Left out 1 match in folders of other people's code or of built files.");
  expect(log).not.toContain("RuleID");

  // The scripts were fetched through the proxy, with GET, and nothing else was sent by that step.
  const requests = await proxyRequests(id);
  expect(requests.filter((one) => one.path === "/assets/app.js" && one.decision === "allow").length).toBeGreaterThan(0);
  expect(opened.filter((one) => !one.startsWith("GET ") && !one.startsWith("HEAD ") && !one.startsWith("OPTIONS "))).toEqual([]);

  await page.goto("/findings");
  await page.getByRole("link", { name: "Secret in a script sent to the browser: stripe-access-token" }).click();
  await expect(page.getByText("The target sends this script to every visitor, so every visitor can read what is in it.")).toBeVisible();
  await expect(page.getByText("Qaphela did not try the value, and never does. So it is not known whether it still works.")).toBeVisible();
  await expect(page.getByText(KEYS.script)).toHaveCount(0);
  await page.screenshot({ path: "screenshots/phase-4/p4a-secret-script.png", fullPage: true });
  await page.goto("/findings");
  await page.getByRole("link", { name: "Secret in the source: stripe-access-token in config/payment.php" }).click();
  await expect(page.getByText("It is in the history of the source. Everybody who has a copy of the repository has it, also after the line is removed.")).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-4/p4a-secret-source.png", fullPage: true });
});

test("when the script has no key any more it is not found again, and the one in the history still is", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  leaking = false;
  await useProject(context, WITH);
  const id = await startScan(page, "Quay");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  const steps = await stepsOf(id);
  expect(steps.map((one) => one.summary)).toEqual([
    "Read every commit of the source for secrets: 1 place found. No value was read or tried. 1 observation(s): 0 new finding(s), 1 seen before.",
    "Fetched 2 scripts that the target sends to a browser, with 2 reads, and looked for secrets: 0 places found. No value was read or tried. 0 observation(s): 0 new finding(s), 0 seen before.",
  ]);
  expect((await secretsOf(id)).map((one) => one.title)).toEqual(["Secret in the source: stripe-access-token in config/payment.php"]);
  await nowhere(id);
});

test("without a source folder the first step says why it did not run, and the scripts are still read", async ({ page, context }) => {
  test.setTimeout(20 * 60_000);
  leaking = true;
  await removeProject(WITHOUT);
  await createProject(page, WITHOUT);
  await useProject(context, WITHOUT);
  await registerTarget(page, { name: "Quay", baseUrl: `http://localhost:${PORT}`, profile: "Standard" });
  const id = await startScan(page, "Quay");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 15 * 60_000 });
  const steps = await stepsOf(id);
  expect(steps.map((one) => [one.tool, one.status])).toEqual([
    ["gitleaks", "skipped"],
    ["gitleaks-scripts", "done"],
  ]);
  expect(steps[0]?.summary).toBe("Not run: the project has no source folder. Add one to the project to have it read for secrets.");
  expect((await secretsOf(id)).map((one) => one.title)).toEqual(["Secret in a script sent to the browser: stripe-access-token"]);
  await nowhere(id);
  expect(leftovers()).toBe("");
});
