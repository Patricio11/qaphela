import { expect, test } from "@playwright/test";
import { createVerifyApp } from "../fixtures/verify-app.mjs";
import { createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, the verification stage, through the real interface, with the worker and Docker running. The
 * target (tests/fixtures/verify-app.mjs) has of each kind one thing that is so and one that only looks
 * so to a scanner. A Deep scan has to verify the first and refute the second, where a scanner was taken in.
 */

const PROJECT = "E2E Phase 5 verify";
const TARGET = "Ferry";
const PORT = 4440;
const app = createVerifyApp();

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => app.server.listen(PORT, "127.0.0.1", resolve));
});
test.afterAll(() => {
  app.server.closeAllConnections();
  app.server.close();
});

interface Row extends Record<string, unknown> {
  id: string;
  title: string;
  severity: string;
  said_first: string | null;
  reasons: string[];
  verification: string;
  path: string;
  rules: string[];
  said: string | null;
}
const findingsOf = (scanId: string) =>
  query<Row>(
    `select f.id, f.title, f.severity, f.base_severity as said_first, f.severity_reasons as reasons, f.verification, regexp_replace(f.location->>'value', '^https?://[^/]+', '') as path,
            array_agg(distinct o.rule_id order by o.rule_id) as rules,
            max(case when o.tool = 'verifier' then o.evidence->>'text' end) as said
       from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 group by f.id`,
    [scanId],
  );
const has = (row: Row, rule: string) => row.rules.some((one) => one === rule || one.startsWith(`${rule}-`));

test("a Deep scan verifies what is so and refutes what only looks so", async ({ page, context }) => {
  test.setTimeout(45 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: TARGET, baseUrl: `http://localhost:${PORT}`, profile: "Deep", confirmDeep: true });
  const scanId = await startScan(page, TARGET);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 40 * 60_000 });
  expect(leftovers()).toBe("");

  const [step] = await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'verify'", [scanId]);
  expect(step?.status).toBe("done");
  expect(step?.summary).toMatch(/^Tested \d+ findings? of the scanners again by a second method: \d+ verified, \d+ not found again, 0 could not be told\./);

  const all = await findingsOf(scanId);
  const at = (rule: string, path: RegExp) => all.filter((row) => has(row, rule) && path.test(row.path));

  // A script in the address: it runs on /search, and on /notes the page's policy stops it.
  const [ran] = at("zap:40012", /^\/search\?/);
  expect(ran?.verification).toBe("verified");
  expect(ran?.rules).toContain("verifier:browser");
  expect(ran?.said).toMatch(/^Verified in a browser: a script in the parameter q ran in the page\. It set a mark and did nothing else\.\n\nGET http:\/\/localhost:4440\/search\?q=/);
  expect(ran?.said).toMatch(/Loaded in Chromium \d+, in a container, through the proxy\./);
  const [stopped] = at("zap:40012", /^\/notes\?/);
  expect(stopped?.verification).toBe("refuted");
  expect(stopped?.said).toMatch(/^A browser did not run it: the page came back, and the script in the parameter q did not run in Chromium \d+\./);
  // What the scanner said stays as it was, and the rating says Info and why (lib/engine/risk.ts). Verified raises nothing.
  expect([ran?.said_first, ran?.severity]).toEqual(["high", "high"]);
  expect([stopped?.said_first, stopped?.severity]).toEqual(["high", "info"]);
  expect(stopped?.reasons.at(-1)).toBe("Rated Info, not High: a second method did not find it again, so the verification stage refuted it. What the first tool said is kept, and a person can still confirm the finding.");
  expect(stopped?.reasons.slice(0, -1)).toEqual(ran?.reasons);

  // A file: the configuration of a git repository is one. Both scanners that reported it are answered.
  const [git] = at("nuclei:git-config", /^\/\.git\/config$/);
  expect(git?.verification).toBe("verified");
  expect(git?.said).toMatch(/^Verified by a second fetch: the answer has the form of the configuration of a git repository\./);
  expect(git?.said).toContain("Content: not kept");
  expect(git?.said).not.toContain("repositoryformatversion");
  expect(at("zap:40035", /^\/\.git\/config$/)[0]?.verification).toBe("verified");
  // The page of words about metrics took no scanner in, so there is nothing to refute. The step asked for it only as the scanners did.
  expect(at("nuclei:prometheus-metrics", /./)).toEqual([]);

  // Everything else says that no second method looked at it.
  for (const row of all.filter((one) => !one.rules.some((rule) => rule.startsWith("verifier:")))) expect(["unverified", "verified"], row.title).toContain(row.verification);

  // The browser went through the proxy, to the target and nowhere else, and the mark is the only script that was sent.
  const marked = app.opened.filter((one) => one.includes("dataset.qaphela") && !one.includes("dataset.qaphelaCookies"));
  expect(marked.length).toBe(2);
  for (const one of marked) expect(one).toMatch(/^GET \/(search|notes)\?q=/);
  // Where the script ran, the page was loaded once more to see which cookies a script reads there. Nowhere else.
  const looked = app.opened.filter((one) => one.includes("dataset.qaphelaCookies"));
  expect(looked.length).toBe(1);
  expect(looked[0]).toMatch(/^GET \/search\?q=/);
  const requests = await proxyRequests(scanId);
  // The container of the browser has no way out but the proxy, and the proxy let nothing through to another host.
  expect(requests.filter((one) => one.decision === "allow" && !(one.host === "localhost" && one.port === PORT))).toEqual([]);

  // The page of the finding says it, with what the second method saw.
  await page.goto(`/scans/${scanId}`);
  const rows = page.getByRole("listitem");
  await expect(rows.filter({ hasText: "/search?" }).filter({ hasText: "Cross Site Scripting (Reflected)" }).getByText("Verified", { exact: true })).toBeVisible();
  await expect(rows.filter({ hasText: "/notes?" }).filter({ hasText: "Cross Site Scripting (Reflected)" }).getByText("Not found again", { exact: true })).toBeVisible();
  await page.goto(`/findings/${ran!.id}`);
  await expect(page.getByText("Verified by a second method", { exact: true })).toBeVisible();
  await expect(page.getByText(/Only a script that ran can do that\./)).toBeVisible();
  await expect(page.getByText("Also looked at, and it changed nothing:")).toBeVisible();
  await expect(page.getByText("It is verified: a second look proved it. That raises no severity.")).toBeVisible();
  await expect(page.getByText("A visitor who is not signed in reached it. That is shown and changes no severity.")).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-verified.png", fullPage: true });
  await page.goto(`/findings/${stopped!.id}`);
  await expect(page.getByText("A second method did not find it again", { exact: true })).toBeVisible();
  await expect(page.getByText(/^Rated Info, not High: a second method did not find it again/)).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-refuted.png", fullPage: true });
});
