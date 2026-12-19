import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { NOT_THE_PROJECTS, PLANTED_ADVISORIES, PLANTED_CHECKS, PLANTED_COMPOSER, PLANTED_EXPLOITED, PLANTED_IMPORTS, PLANTED_NPM, writePlantedRepo } from "../fixtures/planted-repo.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 4A, dependencies, through the real interface, with the worker and Docker running. The source
 * folder has packages with advisories that have been public for years, and lockfiles in `node_modules`
 * and `vendor` that are not the project's own.
 *
 * It needs the internet once a day: the databases of advisories and CISA's catalogue of known exploited
 * vulnerabilities are fetched when they are older. Three of the planted advisories are in that catalogue.
 */

const WITH = "E2E Phase 4A packages";
const WITHOUT = "E2E Phase 4A no source";
const PORT = 4431;
const opened: string[] = [];
const app = http.createServer((req, res) => {
  opened.push(`${req.method} ${req.url}`);
  res.writeHead(200, { "content-type": "text/html" }).end("<title>Quay</title><h1>Quay</h1>");
});
let repo = "";

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  repo = writePlantedRepo(mkdtempSync(path.join(tmpdir(), "qaphela-planted-")));
  await new Promise<void>((resolve) => app.listen(PORT, "127.0.0.1", resolve));
});
test.afterAll(() => {
  app.closeAllConnections();
  app.close();
  rmSync(repo, { recursive: true, force: true });
});

const sbomStep = (scanId: string) => query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'syft'", [scanId]);

const stepsOf = (scanId: string) => query<{ tool: string; status: string; summary: string }>("select tool, status, summary from scan_steps where scan_id = $1 and tool in ('trivy', 'osv-scanner') order by position", [scanId]);

test("a Standard scan finds every planted advisory with both tools, as one finding each", async ({ page, context }) => {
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
  expect(steps.map((one) => [one.tool, one.status]), JSON.stringify(steps)).toEqual([
    ["trivy", "done"],
    ["osv-scanner", "done"],
  ]);
  expect(steps[0]?.summary).toMatch(/^3 lockfiles read, \d+ known vulnerabilities in their packages\. \d+ configuration problems in Dockerfiles and infrastructure files\. Advisories as of 20\d\d-/);
  expect(steps[1]?.summary).toMatch(/^3 lockfiles checked, \d+ known vulnerabilities in 3 of them\. Advisories as fetched 20\d\d-/);

  // The list of packages (SBOM): made before the two steps, stored with the scan, and it can be saved.
  expect(await sbomStep(id)).toEqual([{ status: "done", summary: "10 packages listed from 3 files. Stored with this scan as a CycloneDX 1.7 document, which can be saved from the scan's page." }]);
  expect(await query("select spec_version, tool, packages, files from scan_sboms where scan_id = $1", [id])).toEqual([{ spec_version: "1.7", tool: "syft 1.57.2", packages: 10, files: ["composer.lock", "package-lock.json", "tools/package-lock.json"] }]);
  await page.reload();
  await expect(page.getByText("10 packages of the source, named in 3 files, as syft 1.57.2 listed them.")).toBeVisible();
  const link = page.getByRole("link", { name: "Save the list (SBOM, CycloneDX 1.7)" });
  await expect(link).toHaveAttribute("href", `/api/scans/${id}/sbom`);
  const saved = await page.request.get(`/api/scans/${id}/sbom`);
  expect(saved.status()).toBe(200);
  expect(saved.headers()["content-type"]).toContain("application/vnd.cyclonedx+json");
  expect(saved.headers()["content-disposition"]).toBe(`attachment; filename="sbom-${id.slice(0, 8)}.cdx.json"`);
  const document = (await saved.json()) as { bomFormat: string; components: { type: string; name: string; version?: string }[] };
  expect(document.bomFormat).toBe("CycloneDX");
  const listed = document.components.filter((one) => one.type === "library").map((one) => `${one.name} ${one.version}`);
  for (const [name, version] of [...Object.entries(PLANTED_NPM), ...Object.entries(PLANTED_COMPOSER)]) expect(listed).toContain(`${name} ${version}`);
  for (const name of NOT_THE_PROJECTS) expect(JSON.stringify(document)).not.toContain(name);
  expect((await page.request.get("/api/scans/00000000-0000-4000-8000-000000000000/sbom")).status()).toBe(404);
  expect((await page.request.get("/api/scans/nothing/sbom")).status()).toBe(400);
  const sbomLog = (await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool = 'syft'", [id])).map((one) => one.line).join("\n");
  expect(sbomLog).toContain("Read composer.lock: 5 packages.");
  expect(sbomLog).not.toContain("bomFormat");
  await page.screenshot({ path: "screenshots/phase-4/p4a-sbom.png", fullPage: true });

  const found = await query<{ title: string; severity: string; category: string; tools: string[]; location: { kind: string; value: string } }>(
    "select f.title, f.severity, f.category, f.location, array_agg(distinct o.tool order by o.tool) as tools from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and f.category in ('deps', 'config') group by f.id",
    [id],
  );
  for (const [name, advisories] of Object.entries(PLANTED_ADVISORIES)) {
    for (const advisory of advisories) {
      const rows = found.filter((one) => one.title === `${name}: ${advisory}`);
      expect(rows.map((one) => one.tools), `${name}: ${advisory}`).toEqual([["osv-scanner", "trivy"]]);
    }
  }
  // Nothing that only a folder of other people's code names.
  const everything = JSON.stringify(found);
  for (const name of NOT_THE_PROJECTS) expect(everything).not.toContain(name);
  // Where the two tools disagree the higher severity stays, though the lower one came last.
  expect(found.find((one) => one.title === "symfony/http-kernel: CVE-2022-24894")?.severity).toBe("high");
  expect(found.find((one) => one.title === "minimist: CVE-2021-44906")?.severity).toBe("critical");

  const checks = await query<{ rule_id: string }>("select o.rule_id from observations o where o.scan_id = $1 and o.tool = 'trivy' and o.rule_id like 'trivy:DS-%'", [id]);
  for (const check of PLANTED_CHECKS) expect(checks.map((one) => one.rule_id)).toContain(`trivy:${check}`);

  // The log has what the tools say about themselves, and never the reports.
  const logged = await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool in ('trivy', 'osv-scanner')", [id]);
  const log = logged.map((one) => one.line).join("\n");
  expect(log).toContain("The scan itself has no network.");
  expect(log).toContain("Read tools/package-lock.json");
  expect(log).not.toContain("VulnerabilityID");
  expect(log).not.toContain('"vulnerabilities"');

  // These steps sent nothing to the target: every request of the scan came through the proxy, from another step.
  expect(opened.length).toBeGreaterThan(0);

  // What CISA lists as used in attacks is marked, and nothing else is.
  const marked = await query<{ title: string; cve: string }>("select title, known_exploited->>'cve' as cve from findings where last_seen_scan_id = $1 and known_exploited is not null order by title", [id]);
  expect(marked).toEqual(Object.entries(PLANTED_EXPLOITED).map(([name, cve]) => ({ title: `${name}: ${cve}`, cve })).sort((a, b) => a.title.localeCompare(b.title)));
  expect(log).toMatch(/Compared with CISA's catalogue of known exploited vulnerabilities, as released 20\d\d-\d\d-\d\d \d\d:\d\d UTC: \d{4,} entries/);

  await page.goto("/findings");
  // They are listed first: a High one that is known to be exploited stands above a Critical one that is not.
  const titles = await page.locator("li h3").allTextContents();
  expect([...titles.slice(0, 3)].sort()).toEqual(marked.map((one) => one.title));
  expect(titles.indexOf("laravel/framework: CVE-2018-15133")).toBeLessThan(titles.indexOf("minimist: CVE-2021-44906"));
  await expect(page.getByText("Known to be exploited", { exact: true })).toHaveCount(3);
  await page.screenshot({ path: "screenshots/phase-4/p4a-exploited-first.png" });
  await page.getByRole("link", { name: "facade/ignition: CVE-2021-3129" }).click();
  await expect(page.getByText("CVE-2021-3129 is in CISA's catalogue of vulnerabilities that are known to have been used in attacks, since 2023-09-18: Laravel Ignition File Upload Vulnerability. It is known to be used in ransomware campaigns.")).toBeVisible();
  await expect(page.getByText("This is why it is listed first and rated at least High. It does not say that this target was attacked.")).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-4/p4a-exploited.png", fullPage: true });

  // The rating (Phase 5): each finding keeps what the tool said, and every move of its severity has a sentence.
  expect(log).toMatch(/Compared with the EPSS scores of FIRST for 20\d\d-\d\d-\d\d: \d+ of the CVE numbers named here have a score\./);
  const rated = await query<{ title: string; severity: string; said: string; reasons: string[]; first: string[]; epss: number | null; exploited: boolean }>(
    "select title, severity, base_severity as said, severity_reasons as reasons, base_severity_reasons as first, (epss->>'score')::float as epss, known_exploited is not null as exploited from findings where last_seen_scan_id = $1 and category = 'deps'",
    [id],
  );
  const RANK = ["info", "low", "medium", "high", "critical"];
  console.log(rated.map((one) => `rated  ${one.title}  ${one.said} > ${one.severity}  epss ${one.epss}${one.exploited ? "  exploited" : ""}`).sort().join("\n"));
  for (const one of rated) {
    expect(one.reasons.slice(0, one.first.length), one.title).toEqual(one.first);
    const moves = one.reasons.slice(one.first.length);
    for (const move of moves) expect(move, one.title).toMatch(/^Raised from /);
    expect(RANK.indexOf(one.severity), one.title).toBeGreaterThanOrEqual(RANK.indexOf(one.said));
    if (one.severity !== one.said) expect(moves.length, one.title).toBeGreaterThan(0);
    if (one.exploited) expect(RANK.indexOf(one.severity), one.title).toBeGreaterThanOrEqual(RANK.indexOf("high"));
    if (one.epss !== null && one.epss >= 0.5 && one.severity !== "critical") expect(moves.some((move) => move.includes("EPSS gives")), one.title).toBe(true);
    if (one.epss !== null && one.epss < 0.5) expect(moves.some((move) => move.includes("EPSS gives")), one.title).toBe(false);
  }
  expect(rated.filter((one) => one.epss !== null).length).toBeGreaterThan(3);
  // Laravel's flaw is known to be exploited, and on 2026-12-18 EPSS gave it 0.77. The scores are FIRST's and change every day.
  const laravel = rated.find((one) => one.title === "laravel/framework: CVE-2018-15133");
  expect(laravel?.epss).not.toBeNull();
  const raised = (laravel?.epss ?? 0) >= 0.5;
  expect([laravel?.said, laravel?.severity]).toEqual(["high", raised ? "critical" : "high"]);

  // Its page says what moved the severity, and what was looked at and moved nothing.
  await page.goto("/findings");
  await page.getByRole("link", { name: "laravel/framework: CVE-2018-15133" }).click();
  if (raised) {
    await expect(page.getByText(/^Raised from High to Critical: EPSS gives CVE-2018-15133 a probability of 0\.\d+ that it is used in an attack in the 30 days after 20\d\d-\d\d-\d\d\./)).toBeVisible();
    await expect(page.getByText(/The threshold is Qaphela's own: FIRST publishes none\.$/)).toBeVisible();
  } else {
    await expect(page.getByText(/^EPSS gives CVE-2018-15133 a probability of 0\.\d+ .* That is below 0\.5, so the severity is not changed\.$/)).toBeVisible();
  }
  await expect(page.getByText("Also looked at, and it changed nothing:")).toBeVisible();
  await expect(page.getByText(new RegExp(`^CVE-2018-15133 is in CISA's catalogue of known exploited vulnerabilities\\. The finding is ${raised ? "Critical" : "High"} already`))).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-risk.png", fullPage: true });

  // Whether the source imports the package: said for each finding where it can be told, and for no other.
  const uses = await query<{ name: string; state: string | null; files: string[] | null; severity: string; exploited: boolean; title: string }>(
    "select location->>'value' as name, imported->>'state' as state, imported->'files' as files, severity, known_exploited is not null as exploited, title from findings where last_seen_scan_id = $1 and category = 'deps'",
    [id],
  );
  const statesOf = (name: string) => [...new Set(uses.filter((one) => one.name === name).map((one) => one.state))];
  for (const [name, files] of Object.entries(PLANTED_IMPORTS.imported)) {
    expect(statesOf(name), name).toEqual(["imported"]);
    expect(uses.find((one) => one.name === name)?.files).toEqual(files);
  }
  for (const name of PLANTED_IMPORTS.notImported) expect(statesOf(name), name).toEqual(["not-imported"]);
  for (const name of PLANTED_IMPORTS.cannotTell) expect(statesOf(name), name).toEqual([null]);
  const counted = (state: string | null) => uses.filter((one) => one.state === state).length;
  expect(steps[1]?.summary).toContain(" in packages the source imports and ");
  expect(log).toContain("Read what the source imports: 1 JavaScript or TypeScript file and 1 PHP file. Only npm and Composer packages are looked up.");
  // Within a severity they come after the others, and none is left out. minimist is Critical and not imported.
  await page.goto("/findings");
  const order = await page.locator("li h3").allTextContents();
  expect(order.length).toBeGreaterThanOrEqual(uses.length);
  const others = uses.filter((one) => one.severity === "critical" && !one.exploited && one.state !== "not-imported");
  expect(others.length).toBeGreaterThan(0);
  for (const one of others) expect(order.indexOf(one.title), one.title).toBeLessThan(order.indexOf("minimist: CVE-2021-44906"));
  const firstHigh = uses.find((one) => one.severity === "high" && !one.exploited);
  expect(order.indexOf("minimist: CVE-2021-44906")).toBeLessThan(order.indexOf(firstHigh?.title ?? ""));
  await expect(page.getByText("Not imported by the source", { exact: true })).toHaveCount(counted("not-imported"));
  await page.screenshot({ path: "screenshots/phase-4/p4a-not-imported.png" });

  await page.goto("/findings");
  await expect(page.getByText("minimist: CVE-2021-44906").first()).toBeVisible();
  await page.getByText("minimist: CVE-2021-44906").first().click();
  await expect(page.getByText("minimist@1.2.5 (fixed in 1.2.6) CVE-2021-44906").first()).toBeVisible();
  await expect(page.getByText("Update minimist from 1.2.5 to 1.2.6 or later").first()).toBeVisible();
  await expect(page.getByText("No file of the source imports minimist by name, so this is listed below the findings of the same severity. It can still run, as a part of another package: it is not hidden, and its severity is not changed.")).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-4/p4a-package.png", fullPage: true });
});

test("the second scan sees the same findings again, and fetches nothing", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  await useProject(context, WITH);
  const id = await startScan(page, "Quay");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  const steps = await stepsOf(id);
  for (const one of steps) {
    expect(one.status, one.summary).toBe("done");
    expect(one.summary).toMatch(/ 0 new finding\(s\), \d+ seen before\.$/);
  }
  const logged = await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool in ('trivy', 'osv-scanner')", [id]);
  expect(logged.map((one) => one.line).join("\n")).not.toContain("Fetching");
  await page.screenshot({ path: "screenshots/phase-4/p4a-scan.png", fullPage: true });
});

test("without a source folder both steps say why they did not run", async ({ page, context }) => {
  test.setTimeout(20 * 60_000);
  await removeProject(WITHOUT);
  await createProject(page, WITHOUT);
  await useProject(context, WITHOUT);
  await registerTarget(page, { name: "Quay", baseUrl: `http://localhost:${PORT}`, profile: "Standard" });
  const id = await startScan(page, "Quay");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 15 * 60_000 });
  const steps = await stepsOf(id);
  expect(steps.map((one) => [one.tool, one.status, one.summary])).toEqual([
    ["trivy", "skipped", "Not run: the project has no source folder. Add one to the project to have its packages checked."],
    ["osv-scanner", "skipped", "Not run: the project has no source folder. Add one to the project to have its packages checked."],
  ]);
  // No list of packages either: none is stored, the page has no row for it, and there is nothing to save.
  expect(await sbomStep(id)).toEqual([{ status: "skipped", summary: "Not run: the project has no source folder. Add one to the project to have its packages checked." }]);
  await page.reload();
  await expect(page.getByText("What was scanned")).toBeVisible();
  await expect(page.getByText("Save the list")).toHaveCount(0);
  expect((await page.request.get(`/api/scans/${id}/sbom`)).status()).toBe(404);
  expect(leftovers()).toBe("");
});
