import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, type Page, test } from "@playwright/test";
import { createScanAuthority } from "../../scanner-images/egress-proxy/certs";
import { createPlantedApp, overTls } from "../fixtures/planted-app.mjs";
import { createVerifyApp } from "../fixtures/verify-app.mjs";
import { leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, the retest of what the other steps reported, through the real interface, with the worker
 * and Docker running: a secret in the source (gitleaks), the TLS test (testssl) and the probe (httpx)
 * on a target over https, and ZAP on the Deep profile, where its active scan runs in a retest too.
 *
 * One project with a source folder that is a git repository with a made-up key in it, and two
 * targets: the ferry of the verification stage (verify-app.mjs) on Deep, and the planted app over
 * TLS on Recon.
 */

const PROJECT = "E2E Phase 5 retest rest";
const [TLS_PORT, FERRY] = [4464, 4465];
/** A made-up key in the form of a payment provider's secret key. */
const KEY = `sk_live_${randomBytes(15).toString("hex")}`;

const tlsApp = createPlantedApp(TLS_PORT);
// eslint-disable-next-line no-restricted-syntax -- a certificate has to be valid now, on the real clock
const secure = overTls(tlsApp, createScanAuthority(new Date()).contextFor("localhost"));
const ferry = createVerifyApp();
let repo = "";

const listen = (server: net.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", ...args], { cwd: repo, encoding: "utf8" }).trim();
/** The source folder as a new repository with one commit. `leaking`: the key is in a file of it. */
function writeRepo(leaking: boolean) {
  rmSync(path.join(repo, ".git"), { recursive: true, force: true });
  mkdirSync(path.join(repo, "config"), { recursive: true });
  writeFileSync(path.join(repo, "config", "payment.php"), `<?php\nreturn [\n    'secret' => ${leaking ? `'${KEY}'` : "getenv('PAYMENT_SECRET')"},\n];\n`);
  writeFileSync(path.join(repo, "index.php"), "<?php\necho 'Ferry';\n");
  git("init", "-q", ".");
  git("add", "-A");
  git("commit", "-q", "-m", "first");
}

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  // The folder the project already names, when a test is run alone after the first one made the project.
  const [made] = await query<{ repo_path: string | null }>("select repo_path from projects where name = $1", [PROJECT]);
  repo = made?.repo_path ?? mkdtempSync(path.join(tmpdir(), "qaphela-retest-rest-"));
  mkdirSync(repo, { recursive: true });
  writeRepo(true);
  await Promise.all([listen(secure, TLS_PORT), listen(ferry.server, FERRY)]);
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  tlsApp.closeAllConnections();
  secure.close();
  ferry.server.closeAllConnections();
  ferry.server.close();
  rmSync(repo, { recursive: true, force: true });
});

const stepsOf = async (scanId: string) => (await query<{ tool: string; status: string }>("select tool, status from scan_steps where scan_id = $1 order by position", [scanId])).map((row) => `${row.tool} ${row.status}`);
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
  await expect(scanStatus(page)).toContainText("Done", { timeout: 40 * 60_000 });
  expect(leftovers()).toBe("");
  await page.getByRole("link", { name: "The finding", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/findings/${findingId}$`));
  return id;
}

/** A finding of the project that these steps reported in a scan, and no others beside the second look. */
async function findingBy(steps: string[], rule: string): Promise<string> {
  const rows = await query<{ id: string }>(
    `select f.id from findings f join observations o on o.finding_id = f.id join scan_steps st on st.id = o.step_id join scans s on s.id = o.scan_id join projects p on p.id = f.project_id
      where p.name = $1 and s.kind = 'scan' and st.tool <> 'verify'
      group by f.id having array_agg(distinct st.tool order by st.tool) = $2::text[] and bool_or(o.rule_id like $3)
      order by f.id limit 1`,
    [PROJECT, [...steps].sort(), rule],
  );
  expect(rows, `${steps.join("+")} ${rule}`).toHaveLength(1);
  return rows[0]?.id ?? "";
}

test("a project with a source folder, a Deep target and a target over TLS, and a scan of both", async ({ page, context }) => {
  test.setTimeout(90 * 60_000);
  await removeProject(PROJECT);
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(PROJECT);
  await dialog.locator("[name=repoPath]").fill(repo);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await useProject(context, PROJECT);

  await registerTarget(page, { name: "Ferry", baseUrl: `http://localhost:${FERRY}`, profile: "Deep", confirmDeep: true });
  await registerTarget(page, { name: "Over TLS", baseUrl: `https://localhost:${TLS_PORT}`, profile: "Recon" });
  for (const name of ["Ferry", "Over TLS"]) {
    await startScan(page, name);
    await expect(scanStatus(page)).toContainText("Done", { timeout: 40 * 60_000 });
    expect(leftovers()).toBe("");
  }
});

test("a finding of ZAP on the Deep profile: the page says the active scan runs, and it runs, and sees the script that is put into the page", async ({ page }) => {
  test.setTimeout(60 * 60_000);
  const xss = await findingBy(["zap"], "zap:40012%");
  await page.goto(`/findings/${xss}`);
  await expect(panel(page)).toContainText("On the Deep profile ZAP runs its active scan too, as in a scan: it sends crafted requests and can take a quarter of an hour or longer.");

  ferry.opened.length = 0;
  const id = await retest(page, xss);
  expect(await stepsOf(id)).toEqual(["egress-proxy done", "httpx done", "katana done", "zap done"]);
  const [zap] = await query<{ title: string }>("select title from scan_steps where scan_id = $1 and tool = 'zap'", [id]);
  expect(zap?.title).toBe("Scan with OWASP ZAP: passive, then active");
  // The active scan asked: a crafted value was sent where the page puts it back.
  expect(ferry.opened.some((line) => /^GET \/search\?q=.*(%3C|<)/i.test(line))).toBe(true);
  await expect(lastRetest(page)).toContainText(SEEN);
});

test("a secret in the source: only gitleaks runs, nothing is sent to the target, and a repository without the key is looked at and it is not seen", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const secret = await findingBy(["gitleaks"], "gitleaks:%");
  await page.goto(`/findings/${secret}`);
  await expect(panel(page)).toContainText("It reads the source folder of the project again and runs the step gitleaks. Nothing is sent to the target, and the target does not have to answer.");

  ferry.opened.length = 0;
  const still = await retest(page, secret);
  expect(await stepsOf(still)).toEqual(["egress-proxy done", "gitleaks done"]);
  await expect(lastRetest(page)).toContainText(SEEN);

  // The fix, as far as a repository goes: the key is in no file and in no commit of it.
  writeRepo(false);
  const gone = await retest(page, secret);
  expect(await stepsOf(gone)).toEqual(["egress-proxy done", "gitleaks done"]);
  await expect(lastRetest(page)).toContainText(NOT_SEEN);
  expect(ferry.opened).toEqual([]);
  // The key is in nothing a retest wrote.
  const [held] = await query<{ n: string }>(
    "select (select count(*) from observations t join scans c on c.id = t.scan_id where c.kind = 'retest' and t::text like $1) + (select count(*) from scan_step_logs t join scans c on c.id = t.scan_id where c.kind = 'retest' and t::text like $1) as n",
    [`%${KEY}%`],
  );
  expect(Number(held?.n)).toBe(0);
});

test("a finding of the TLS test, on a target over https: the crawl and testssl", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const tls = await findingBy(["testssl"], "testssl:cert_chain_of_trust");
  await page.goto(`/findings/${tls}`);
  await expect(panel(page)).toContainText("and runs the step testssl.");
  const id = await retest(page, tls);
  expect(await stepsOf(id)).toEqual(["egress-proxy done", "httpx done", "katana done", "testssl done"]);
  await expect(lastRetest(page)).toContainText(SEEN);
});

test("a finding of the probe: the crawl is all that runs, since the probe is its first step", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const server = await findingBy(["httpx"], "httpx:server-header");
  await page.goto(`/findings/${server}`);
  await expect(panel(page)).toContainText("and runs the step httpx.");
  const id = await retest(page, server);
  expect(await stepsOf(id)).toEqual(["egress-proxy done", "httpx done", "katana done"]);
  await expect(lastRetest(page)).toContainText(SEEN);
});
