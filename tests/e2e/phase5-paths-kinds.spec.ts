import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { createPlantedApp } from "../fixtures/planted-app.mjs";
import { leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, attack paths through the source and through an address, and the tests of those links,
 * through the real interface, with the worker and Docker running.
 *
 * The planted app hands out the whole `.git` folder of a repository, and that repository is the
 * source folder of the project, with a payment key in one file. The app also hands out its
 * specification, which names an operation that fails and that no page leads to.
 *
 * Two paths have to stand. The `.git` folder leads to the key, and the verification stage has to
 * show that it is the same repository: by the commit, and by fetching one object. The specification
 * leads to the fault that the API test found. Both are "supported": the join was seen, and the
 * finding each leads to has no second method.
 */

const PROJECT = "E2E Phase 5 paths kinds";
const PORT = 4472;
const KEY = `sk_live_${randomBytes(15).toString("hex")}`;

// A fixed folder, written anew every time this file is loaded: a repository with one commit.
const repo = path.join(tmpdir(), "qaphela-paths-kinds");
const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", ...args], { cwd: repo, encoding: "utf8" }).trim();
rmSync(repo, { recursive: true, force: true });
mkdirSync(path.join(repo, "config"), { recursive: true });
writeFileSync(path.join(repo, "config", "payment.php"), `<?php\nreturn [\n    'secret' => '${KEY}',\n];\n`);
writeFileSync(path.join(repo, "index.php"), "<?php\necho 'Planted';\n");
git("init", "-q", ".");
git("add", "-A");
git("commit", "-q", "-m", "first");
const commit = git("rev-parse", "HEAD");

const app = createPlantedApp(PORT, PORT + 1, { git: path.join(repo, ".git") });
const asked: string[] = [];
app.on("request", (req) => asked.push(`${req.method} ${req.url}`));

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => new Promise<void>((resolve) => app.listen(PORT, "127.0.0.1", resolve)));
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  app.closeAllConnections();
  app.close();
});

const linksOf = () =>
  query<{ link: string; state: string; about: string }>(
    `select (select string_agg(distinct split_part(o.rule_id, ':', 1), '+' order by split_part(o.rule_id, ':', 1)) from observations o where o.finding_id = l.finding_id and o.tool <> 'verifier') || ' > ' ||
            (select string_agg(distinct split_part(o.rule_id, ':', 1), '+' order by split_part(o.rule_id, ':', 1)) from observations o where o.finding_id = l.related_finding_id and o.tool <> 'verifier') as link,
            l.state, l.about
       from finding_links l join findings f on f.id = l.finding_id join projects p on p.id = f.project_id
      where p.name = $1 and l.kind = 'leads_to' order by 1`,
    [PROJECT],
  );

test("a .git folder that is handed out leads to the key in the source, a specification to the fault it names, and the stage tests both links", async ({ page, context }) => {
  test.setTimeout(60 * 60_000);
  await removeProject(PROJECT);
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(PROJECT);
  await dialog.locator("[name=repoPath]").fill(repo);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Planted", baseUrl: `http://localhost:${PORT}`, profile: "Standard" });

  const scanId = await startScan(page, "Planted");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 50 * 60_000 });
  expect(leftovers()).toBe("");

  // The test of the link to the source: the commit, seven characters of it, and that an object came back.
  const tests = await query<{ text: string; facts: { gives?: unknown[]; shown?: unknown[] } | null; verification: string }>(
    "select o.evidence->>'text' as text, o.facts, f.verification from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.rule_id = 'verifier:same-source'",
    [scanId],
  );
  expect(tests.length).toBeGreaterThan(0);
  for (const one of tests) {
    expect(one.text).toMatch(new RegExp(`^The link to the source was tested and shown: the repository that the site hands out is at commit ${commit.slice(0, 7)}, which is a commit of the source that was scanned, and the object of that commit was fetched\\.`));
    expect(one.text).toContain("Content: not kept");
    expect(one.text).not.toContain(commit);
    expect(one.facts).toEqual({ gives: [{ kind: "source", value: "the source of the target" }], shown: [{ kind: "source", value: "the source of the target" }] });
  }
  // What the stage asked the folder for: where it is, its branch, and one object. Reads only.
  const folder = asked.filter((one) => one.includes("/.git/"));
  expect(folder).toContain("GET /.git/HEAD");
  expect(folder).toContain(`GET /.git/objects/${commit.slice(0, 2)}/${commit.slice(2)}`);
  expect(folder.every((one) => /^(GET|HEAD) /.test(one))).toBe(true);
  // And the control: one object that cannot exist, which the app refused.
  expect(folder.filter((one) => /^GET \/\.git\/objects\/[0-9a-f]{2}\/[0-9a-f]{38}$/.test(one) && !one.includes(commit.slice(2))).length).toBeGreaterThan(0);

  const links = await linksOf();
  const toKey = links.filter((one) => one.link.endsWith("> gitleaks"));
  expect(toKey.length, JSON.stringify(links)).toBeGreaterThan(0);
  for (const one of toKey) {
    expect(one.state).toBe("supported");
    expect(one.about).toBe(
      "The .git folder that the site hands out is a copy of its source, and the next finding is in the source that was scanned. The repository that the site hands out holds a commit of the source that was scanned, and one of its objects was fetched, in one scan. The next finding itself is not verified: no second method looked at it.",
    );
  }
  const toFault = links.filter((one) => one.link.endsWith("> schemathesis"));
  expect(toFault.length, JSON.stringify(links)).toBeGreaterThan(0);
  for (const one of toFault) {
    expect(one.state).toBe("supported");
    expect(one.about).toMatch(/^The specification that the site hands out names \/api\/items\/\S+, where the next finding is, and no page of the site leads there\. The file was read in the scan that found the next finding, and the scan knew the address from nowhere else\. The next finding itself is not verified: no second method looked at it\.$/);
  }
  // Nothing else is joined: no other finding of this target gives what another needs.
  expect(links.length).toBe(toKey.length + toFault.length);

  // The second fetch of the specification says which addresses it read.
  const [spec] = await query<{ text: string }>("select o.evidence->>'text' as text from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.rule_id = 'verifier:second-fetch' and f.location->>'value' like '%openapi.json'", [scanId]);
  expect(spec?.text).toMatch(/Read for the addresses it names, for attack paths: \d+\. This scan found something at \/api\/items\/\S+, and no page of the site leads there\./);

  // The key is in nothing the scan stored, and nothing left for another host.
  const [held] = await query<{ n: string }>("select (select count(*) from observations where scan_id = $1 and observations::text like $2) + (select count(*) from scan_step_logs where scan_id = $1 and line like $2) as n", [scanId, `%${KEY}%`]);
  expect(Number(held?.n)).toBe(0);
  const requests = await proxyRequests(scanId);
  expect(requests.filter((one) => one.decision === "allow" && !(one.host === "localhost" && one.port === PORT))).toEqual([]);

  // The page of paths: each link with its word, its sentence, and what would prove it.
  await page.goto("/findings/paths");
  await expect(page.getByText("Leads to step 2: supported, not proven.").first()).toBeVisible();
  await expect(page.getByText("holds a commit of the source that was scanned, and one of its objects was fetched, in one scan").first()).toBeVisible();
  await expect(page.getByText("Tested in every scan that sees both: the commit that the folder hands out is looked for in the source that was scanned.").first()).toBeVisible();
  await expect(page.getByText("Tested in every scan that sees both: the specification is read for the address.").first()).toBeVisible();
  await expect(page.getByText("Not rated: no link of it is proven. No finding's own severity was changed.").first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-paths-kinds.png", fullPage: true });
});
