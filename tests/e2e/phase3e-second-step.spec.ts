import type http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { ALICE_PAPER, ALICE_PASSWORD, createSignInApp, INES_PASSWORD, OTP_KEY } from "../fixtures/sign-in-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 3E, through the real interface, with the worker and Docker running: can the second sign-in step
 * be skipped, and does a code work twice. Two copies of one app. The careful one measures false alarms.
 */

const PROJECT = "E2E Phase 3E";
const SHOTS = "screenshots/phase-3";
const COPIES = { "Quay careless": 4415, "Quay careful": 4416 } as const;
type Copy = keyof typeof COPIES;
const made = { "Quay careless": createSignInApp(4415, 4417, { weak: ["skip", "reuse", "older"] }), "Quay careful": createSignInApp(4416, 4417) };
const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await Promise.all(Object.entries(COPIES).map(([name, port]) => listen(made[name as Copy].app, port)));
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  for (const { app } of Object.values(made)) {
    app.closeAllConnections();
    app.close();
  }
});

async function addIdentity(page: Page, fields: Record<string, string>, key?: string) {
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  if (key) await dialog.getByRole("checkbox", { name: /authenticator app/ }).check();
  for (const [label, value] of Object.entries({ "Sign-in address": "/login", "Signed-in check": "/home", ...fields, ...(key ? { "Setup key": key } : {}) })) await dialog.getByLabel(label, { exact: true }).fill(value);
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();
}

test("a project with both copies, an account with codes and an administrator without", async ({ page }) => {
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  for (const [name, port] of Object.entries(COPIES)) {
    await registerTarget(page, { name, baseUrl: `http://localhost:${port}`, profile: "Standard" });
    await page.getByRole("link", { name, exact: true }).click();
    await addIdentity(page, { Label: "alice", "Role (optional)": "user", "Username or email": "alice", Password: ALICE_PASSWORD, "Private text (optional)": ALICE_PAPER }, OTP_KEY);
    await addIdentity(page, { Label: "ines", "Role (optional)": "admin", "Username or email": "ines", Password: INES_PASSWORD });
    await page.goto("/targets");
  }
});

async function scan(page: Page, name: Copy) {
  const id = await startScan(page, name);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  const [session] = await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and title = 'Test the session of alice'", [id]);
  expect(session?.status, session?.summary).toBe("done");
  expect(session?.summary).toContain("whether the second step can be skipped, whether a code works twice, an older code");
  const found = await query<{ rule: string; severity: string; url: string }>("select distinct o.rule_id as rule, f.severity, f.location->>'value' as url from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and (o.rule_id like 'session:second%' or o.rule_id like 'session:code%') order by 1", [id]);
  const stored = await query<{ text: string }>(
    "select line as text from scan_step_logs where scan_id = $1 union all select coalesce(summary, '') from scan_steps where scan_id = $1 union all select e::text from exchanges e where e.scan_id = $1 union all select o::text from observations o where o.scan_id = $1 union all select c::text from change_attempts c where c.scan_id = $1",
    [id],
  );
  for (const secret of [OTP_KEY, ALICE_PASSWORD, INES_PASSWORD, ...made[name].planted.sessions.keys()]) expect(stored.some((row) => row.text.includes(secret))).toBe(false);
  expect(leftovers()).toBe("");
  return { id, found };
}

test("the careless copy: the step can be skipped and a code works twice", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const { id, found } = await scan(page, "Quay careless");
  expect(found).toEqual([
    { rule: "session:code-reuse", severity: "medium", url: "http://localhost:4415/login" },
    { rule: "session:second-step-skipped", severity: "high", url: "http://localhost:4415/papers" },
  ]);
  const [finding] = await query<{ id: string }>("select f.id from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.rule_id = 'session:second-step-skipped'", [id]);
  await page.goto(`/findings/${finding?.id}`);
  await expect(page.getByText("sent its password and no code").first()).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p3e-skipped.png`, fullPage: true });

  // An administrator with a password alone is a question for a person, and no finding.
  const [target] = await query<{ id: string }>("select target_id as id from scans where id = $1", [id]);
  await page.goto(`/targets/${target?.id}/access`);
  await expect(page.getByText("Decide whether such an account should need a second step.")).toHaveCount(1);
  await page.screenshot({ path: `${SHOTS}/p3e-accounts.png`, fullPage: true });
});

test("the careful copy: nothing is reported about the second step", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  expect((await scan(page, "Quay careful")).found).toEqual([]);
});
