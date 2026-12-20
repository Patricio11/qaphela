import { expect, type Page, test } from "@playwright/test";
import { createPlantedApp } from "../fixtures/planted-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, the retest of what the last two reading steps reported, through the real interface, with
 * the worker and Docker running: the API test (schemathesis) and the out-of-band probe, which is a
 * step of the Deep profile alone. One Deep target, the planted app, which has a specification, an
 * operation that fails, and a page that fetches whatever address it is given.
 */

const PROJECT = "E2E Phase 5 retest last";
const PORT = 4470;
const app = createPlantedApp(PORT);
const asked: string[] = [];
app.on("request", (req) => asked.push(`${req.method} ${req.url}`));

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => new Promise<void>((resolve) => app.listen(PORT, "127.0.0.1", resolve)));
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  app.closeAllConnections();
  app.close();
});

const stepsOf = async (scanId: string) => (await query<{ tool: string; status: string }>("select tool, status from scan_steps where scan_id = $1 order by position", [scanId])).map((row) => `${row.tool} ${row.status}`);
const panel = (page: Page) => page.getByRole("region", { name: "Retest", exact: true });
const lastRetest = (page: Page) => panel(page).getByRole("listitem").first();
const SEEN = "Seen again: the finding is still there.";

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

/** A finding of the project that this step alone reported in a scan, beside the second look. */
async function findingBy(step: string): Promise<string> {
  const rows = await query<{ id: string }>(
    `select f.id from findings f join observations o on o.finding_id = f.id join scan_steps st on st.id = o.step_id join scans s on s.id = o.scan_id join projects p on p.id = f.project_id
      where p.name = $1 and s.kind = 'scan' and st.tool <> 'verify' group by f.id having array_agg(distinct st.tool) = array[$2] order by f.severity, f.id limit 1`,
    [PROJECT, step],
  );
  expect(rows, step).toHaveLength(1);
  return rows[0]?.id ?? "";
}

test("a Deep scan of the planted app", async ({ page, context }) => {
  test.setTimeout(90 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Planted", baseUrl: `http://localhost:${PORT}`, profile: "Deep", confirmDeep: true });
  await startScan(page, "Planted");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 80 * 60_000 });
  expect(leftovers()).toBe("");
});

test("a finding of the out-of-band probe: the crawl and the probe, and the server calls the listener again", async ({ page }) => {
  test.setTimeout(40 * 60_000);
  const forgery = await findingBy("oob");
  await page.goto(`/findings/${forgery}`);
  await expect(panel(page)).toContainText("and runs the step oob.");
  await expect(panel(page)).toContainText("The out-of-band probe asks the target to fetch an address of a listener on this machine, for every parameter that takes an address, as in a Deep scan.");
  asked.length = 0;
  const id = await retest(page, forgery);
  expect(await stepsOf(id)).toEqual(["egress-proxy done", "httpx done", "katana done", "oob done"]);
  await expect(lastRetest(page)).toContainText(SEEN);
  // Nothing but reads reached the app.
  expect(asked.filter((line) => !/^(GET|HEAD|OPTIONS) /.test(line))).toEqual([]);
});

test("a finding of the API test: the crawl and schemathesis, which finds the specification again", async ({ page }) => {
  test.setTimeout(40 * 60_000);
  const failing = await findingBy("schemathesis");
  await page.goto(`/findings/${failing}`);
  await expect(panel(page)).toContainText("and runs the step schemathesis.");
  await expect(panel(page)).toContainText("The API test looks for the specification of the API again and sends generated GET requests for up to a minute, as in a scan.");
  asked.length = 0;
  const id = await retest(page, failing);
  expect(await stepsOf(id)).toEqual(["egress-proxy done", "httpx done", "katana done", "schemathesis done"]);
  await expect(lastRetest(page)).toContainText(SEEN);
  expect(asked.filter((line) => !/^(GET|HEAD|OPTIONS) /.test(line))).toEqual([]);
});
