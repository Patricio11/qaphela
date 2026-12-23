import type http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { createRecordApp, RECORD_USERS } from "../fixtures/record-app.mjs";
import { createProject, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 3B record ownership and Phase 6C sequential identifiers, through the real interface with the
 * worker and Docker running. The detail endpoints carry no private text, so ownership is worked out
 * from the scan. Two copies: one with the checks missing, one with them. The second measures false
 * positives.
 */

const PROJECT = "E2E records";
const COPIES = { "Ledger vulnerable": 4403, "Ledger fixed": 4404 } as const;
type Copy = keyof typeof COPIES;

const apps = { "Ledger vulnerable": createRecordApp(4403), "Ledger fixed": createRecordApp(4404, { fixed: true }) };
const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  await Promise.all(Object.entries(COPIES).map(([name, port]) => listen(apps[name as Copy], port)));
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  for (const app of Object.values(apps)) {
    app.closeAllConnections();
    app.close();
  }
});

async function addIdentity(page: Page, name: keyof typeof RECORD_USERS) {
  const user = RECORD_USERS[name];
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: "How it signs in" }).click();
  await page.getByRole("option", { name: "JSON sign-in" }).click();
  const fields = { Label: name, "Sign-in address": "/api/login", "Username field": "email", "Password field": "password", "Username or email": name, Password: user.password, "Signed-in check": "/me" };
  for (const [label, value] of Object.entries(fields)) await dialog.getByLabel(label, { exact: true }).fill(value);
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();
}

async function scan(page: Page, name: Copy): Promise<string> {
  const id = await startScan(page, name);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 20 * 60_000 });
  const [step] = await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'access'", [id]);
  expect(step?.status, step?.summary).toBe("done");
  return id;
}

const accessFindings = (scanId: string) =>
  query<{ rule: string; url: string; severity: string }>(
    "select distinct o.rule_id as rule, f.location->>'value' as url, f.severity from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access'",
    [scanId],
  );
const where = (url: string) => new URL(url).pathname.replace(/\d{2,}/g, "{id}");

test("a project and two copies of the ledger, two test accounts each, no private text", async ({ page }) => {
  test.setTimeout(120_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(page.context(), PROJECT);
  for (const [name, port] of Object.entries(COPIES)) {
    await registerTarget(page, { name, baseUrl: `http://localhost:${port}`, profile: "Standard" });
    await page.getByRole("link", { name, exact: true }).click();
    await expect(page.getByRole("heading", { name, level: 1 })).toBeVisible();
    for (const user of ["alice", "bob"] as const) await addIdentity(page, user);
  }
});

test("the vulnerable copy: the cross-account reads and the sequential ids are reported, and the stranger is untouched", async ({ page }) => {
  test.setTimeout(22 * 60_000);
  const id = await scan(page, "Ledger vulnerable");
  const rules = [...new Set((await accessFindings(id)).map((f) => `${f.rule} ${where(f.url)}`))].sort();
  expect(rules).toEqual(["access:object /api/cards/{id}", "access:object /api/orders/{id}", "access:sequential-id /api/orders/{id}"]);
  expect(apps["Ledger vulnerable"].planted.strangerReads).toBe(0);
  expect(apps["Ledger vulnerable"].planted.writes).toBe(0);
  // Only field names and the masked shape are kept, never a record value.
  const kept = await query<{ text: string }>("select o.evidence::text || f.description as text from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access'", [id]);
  for (const row of kept) for (const value of ["visa", "paid"]) expect(row.text.includes(value)).toBe(false);
});

test("the fixed copy: nothing is reported", async ({ page }) => {
  test.setTimeout(22 * 60_000);
  const id = await scan(page, "Ledger fixed");
  expect(await accessFindings(id)).toEqual([]);
  expect(apps["Ledger fixed"].planted.strangerReads).toBe(0);
});
