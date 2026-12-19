import { execFileSync } from "node:child_process";
import { type BrowserContext, expect, type Page } from "@playwright/test";
import { Client } from "pg";

try {
  process.loadEnvFile(".env");
} catch {
  // DATABASE_URL must already be set.
}

export async function query<T extends Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
  const db = new Client({ connectionString: process.env.DATABASE_URL });
  await db.connect();
  try {
    return (await db.query(sql, params)).rows as T[];
  } finally {
    await db.end();
  }
}

/** The ledger of changes outlives its project, and the database refuses to delete from it. A test clears its own rows by switching that off for one connection. */
export async function removeProject(name: string): Promise<void> {
  const db = new Client({ connectionString: process.env.DATABASE_URL });
  await db.connect();
  try {
    await db.query("set session_replication_role = replica");
    await db.query("delete from change_events where change_id in (select c.id from change_attempts c join projects p on p.id = c.project_id where p.name = $1)", [name]);
    await db.query("delete from change_attempts where project_id in (select id from projects where name = $1)", [name]);
    await db.query("set session_replication_role = origin");
    await db.query("delete from projects where name = $1", [name]);
  } finally {
    await db.end();
  }
}

/**
 * Every test gets a new browser context, so the cookie that says which project is current is
 * gone. Without it the dashboard shows the oldest project, which need not be this file's.
 */
export async function useProject(context: BrowserContext, name: string): Promise<void> {
  const [project] = await query<{ id: string }>("select id from projects where name = $1", [name]);
  if (project) await context.addCookies([{ name: "qaphela-project", value: project.id, domain: "localhost", path: "/" }]);
}

export async function createProject(page: Page, name: string): Promise<void> {
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(name);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("row").filter({ has: page.getByRole("button", { name: `Edit project ${name}`, exact: true }) })).toContainText("Current");
}

export async function registerTarget(page: Page, target: { name: string; baseUrl: string; paths?: string; profile: "Recon" | "Standard" | "Deep"; confirmDeep?: boolean; /** The most requests one scan may send. */ budget?: string }) {
  await page.goto("/targets");
  await page.getByRole("button", { name: "New target" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(target.name);
  await dialog.getByLabel("Base URL").fill(target.baseUrl);
  if (target.paths) await dialog.getByLabel("Path scope (optional)").fill(target.paths);
  await dialog.getByRole("combobox", { name: "Profile" }).click();
  await page.getByRole("option", { name: target.profile }).click();
  if (target.budget) await dialog.getByLabel("Most requests in one scan (optional)").fill(target.budget);
  if (target.confirmDeep) await dialog.getByRole("checkbox", { name: /Deep sends crafted requests/ }).check();
  await dialog.getByRole("button", { name: "Register target" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("heading", { name: target.name })).toBeVisible();
}

/** Ask the worker to check the containment, and wait for the answer to this question. */
export async function checkContainment(page: Page, targetId: string, expected: "Verified" | "Not verified"): Promise<void> {
  const at = async () => (await query<{ at: string | null }>("select containment->>'at' as at from targets where id = $1", [targetId]))[0]?.at;
  const before = await at();
  await page.goto(`/targets/${targetId}`);
  await page.getByRole("button", { name: "Check containment" }).click();
  await expect.poll(at, { timeout: 120_000 }).not.toBe(before);
  await expect(page.getByText(expected, { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Check containment" })).toBeEnabled();
}

/** `approve`: say yes to the tests that change something, in the dialog that asks. */
export async function startScan(page: Page, name: string, approve = false): Promise<string> {
  await page.goto("/targets");
  await page.getByRole("button", { name: `Scan ${name}`, exact: true }).click();
  if (approve) {
    const dialog = page.getByRole("dialog", { name: "This scan can change the target" });
    for (const box of await dialog.getByRole("checkbox").all()) await box.check();
    await dialog.getByRole("button", { name: "Run these tests" }).click();
  }
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  await expect(page.getByRole("heading", { name: `Scan of ${name}`, level: 1 })).toBeVisible();
  return page.url().split("/").pop() ?? "";
}

export const scanStatus = (page: Page) => page.getByRole("status").filter({ hasText: "Queued" });

/** Open every collapsed section whose toggle matches. A toggle renames itself once open, so re-query each time. */
export async function openAll(page: Page, name: RegExp) {
  const closed = page.getByRole("button", { name });
  while ((await closed.count()) > 0) await closed.first().click();
}

export const leftovers = () => execFileSync("docker", ["ps", "-a", "--filter", "label=qaphela.scan", "-q"], { encoding: "utf8" }).trim();

export interface ProxyRequest {
  kind: string;
  method: string;
  host: string;
  port: number;
  path?: string;
  decision: "allow" | "deny";
  reason?: string;
}

/** Every request the scan's egress proxy saw, from the stored step log. This is the record the off-scope test reads. */
export async function proxyRequests(scanId: string): Promise<ProxyRequest[]> {
  const rows = await query<{ line: string }>(
    "select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool = 'egress-proxy' and l.line like '{%\"event\":\"request\"%' order by l.id",
    [scanId],
  );
  const out: ProxyRequest[] = [];
  for (const row of rows) {
    try {
      out.push(JSON.parse(row.line) as ProxyRequest);
    } catch {
      // A line cut short by the log's length limit. It cannot be counted either way.
    }
  }
  return out;
}
