import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { createLaravelApp, LARAVEL_CHANGES, LARAVEL_READS, LARAVEL_SOURCE } from "../fixtures/laravel-app.mjs";
import { leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 3F for Laravel, through the real interface, with the worker and Docker running. The front page
 * links to routes whose source changes something under a harmless name. The app counts what was opened.
 */

const PROJECT = "E2E Phase 3F Laravel";
const PORT = 4409;
const app = createLaravelApp();
let repo = "";

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  repo = mkdtempSync(path.join(tmpdir(), "qaphela-laravel-"));
  for (const [file, text] of Object.entries(LARAVEL_SOURCE)) {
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

test("a Standard scan opens what only reads, and nothing that its Laravel source says changes something", async ({ page }) => {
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
  for (const address of LARAVEL_READS) expect(app.opened, address).toContain(address);
  for (const address of LARAVEL_CHANGES) expect(app.opened, address).not.toContain(address);

  const [stored] = await query<{ source: { state: string; routes: number; changing: number } }>("select summary->'source' as source from scans where id = $1", [id]);
  expect(stored?.source).toMatchObject({ state: "read", routes: 8, changing: 4 });
  await page.reload();
  const refused = page.getByRole("list", { name: "Routes whose source changes something" });
  for (const text of ["app/Http/Middleware/CountMember.php, on 2 routes: Berth::increment", "/berths/{berth}: $berth->update in app/Services/Harbour.php", "/api/rota: Berth::delete in app/Services/Harbour.php"]) await expect(refused).toContainText(text);
  await expect(page.getByRole("list", { name: "Writes that were let through" })).toContainText("VisitLog::create in app/Http/Controllers/BerthController.php: /tides");
  await expect(page.getByText("Installed packages that can add routes of their own, which are not in this list: laravel/fortify.").last()).toBeVisible();
  // A new row or a counter can be allowed. Taking something away cannot.
  await expect(page.getByRole("button", { name: "Allow /berths/{berth}" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Allow app/Http/Middleware/CountMember.php" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Allow /api/rota" })).toHaveCount(0);
  await page.screenshot({ path: "screenshots/phase-3/p3f-laravel.png", fullPage: true });
});
