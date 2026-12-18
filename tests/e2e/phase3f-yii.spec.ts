import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { createYiiApp, YII_CHANGES, YII_READS, YII_SOURCE } from "../fixtures/yii-app.mjs";
import { leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 3F for Yii, through the real interface, with the worker and Docker running. The front page
 * links to pages whose source changes something under a harmless name, and a parameter names the page. The app counts what was opened.
 */

const PROJECT = "E2E Phase 3F Yii";
const PORT = 4421;
const app = createYiiApp();
let repo = "";

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  repo = mkdtempSync(path.join(tmpdir(), "qaphela-yii-"));
  for (const [file, text] of Object.entries(YII_SOURCE)) {
    mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
    writeFileSync(path.join(repo, file), text);
  }
  await new Promise<void>((resolve) => app.listen(PORT, "127.0.0.1", resolve));
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  app.closeAllConnections();
  app.close();
  rmSync(repo, { recursive: true, force: true });
});

test("a Standard scan opens what only reads, and nothing that its Yii source says changes something", async ({ page }) => {
  test.setTimeout(22 * 60_000);
  await removeProject(PROJECT);
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(PROJECT);
  await dialog.locator("[name=repoPath]").fill(repo);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await useProject(page.context(), PROJECT);
  await registerTarget(page, { name: "Slipway", baseUrl: `http://localhost:${PORT}`, profile: "Standard" });

  const id = await startScan(page, "Slipway");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 20 * 60_000 });
  expect(leftovers()).toBe("");
  // The app's own count, not Qaphela's word.
  for (const address of YII_READS) expect(app.opened, address).toContain(address);
  for (const address of YII_CHANGES) expect(app.opened, address).not.toContain(address);

  const [stored] = await query<{ source: { state: string; routes: number; changing: number } }>("select summary->'source' as source from scans where id = $1", [id]);
  expect(stored?.source).toMatchObject({ state: "read", routes: 10, changing: 4 });
  await page.reload();
  const refused = page.getByRole("list", { name: "Routes whose source changes something" });
  for (const text of ["modules/club/Module.php, on 2 routes: Berth::updateAllCounters", "/berth/show: $berth->updateAttributes in components/Harbour.php", "/berth/rota: Berth::deleteAll in components/Harbour.php"]) await expect(refused).toContainText(text);
  await expect(page.getByRole("list", { name: "Writes that were let through" })).toContainText("DB::insert(visit_log) in controllers/BerthController.php: /berth/tides");
  await expect(page.getByText("Modules from installed packages, whose pages are not in this list: gii (yii\\gii\\Module).").last()).toBeVisible();
  // A new row or a counter can be allowed. Taking something away cannot.
  await expect(page.getByRole("button", { name: "Allow /berth/show" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Allow modules/club/Module.php" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Allow /berth/rota" })).toHaveCount(0);
  await page.screenshot({ path: "screenshots/phase-3/p3f-yii.png", fullPage: true });
});
