import { readdirSync } from "node:fs";
import type http from "node:http";
import { tmpdir } from "node:os";
import { expect, type Page, test } from "@playwright/test";
import { ALICE_PASSWORD, createSignInApp, OTP_KEY } from "../fixtures/sign-in-app.mjs";
import { createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Accounts that are hard to sign in to, through the real interface with the worker running: a
 * two-factor code, and single sign-on in a window. A real browser window opens on this computer
 * during the test, twice. The provider's page stands in for the person.
 */

const PROJECT = "E2E Phase 3 sign-in";
const TARGET = "Quay";
const SHOTS = "screenshots/phase-3";
const { app, provider, planted } = createSignInApp(4403, 4404);
const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
const profiles = () => readdirSync(tmpdir()).filter((name) => name.startsWith("qaphela-sign-in-"));
const region = (page: Page) => page.getByRole("region", { name: "Identities" });
const entry = (page: Page, label: string) => region(page).getByRole("listitem").filter({ has: page.getByRole("heading", { name: label }) });

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await Promise.all([listen(app, 4403), listen(provider, 4404)]);
});
test.beforeEach(async ({ context, page }) => {
  await useProject(context, PROJECT);
  const [target] = await query<{ id: string }>("select t.id from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]);
  if (target) await page.goto(`/targets/${target.id}`);
});
test.afterAll(() => {
  for (const server of [app, provider]) {
    server.closeAllConnections();
    server.close();
  }
});

test("an account with two-factor codes signs in, also right after a code was used", async ({ page }) => {
  test.setTimeout(240_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await registerTarget(page, { name: TARGET, baseUrl: "http://localhost:4403", profile: "Recon" });
  await page.getByRole("link", { name: TARGET, exact: true }).click();
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  const fill = async (fields: Record<string, string>) => {
    for (const [label, value] of Object.entries(fields)) await dialog.getByLabel(label, { exact: true }).fill(value);
  };
  await fill({ Label: "alice", "Role (optional)": "user", "Sign-in address": "/login", "Username or email": "alice", Password: ALICE_PASSWORD, "Signed-in check": "/home" });
  await dialog.getByRole("checkbox", { name: /authenticator app/ }).check();
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  // A code is what people reach for first.
  await fill({ "Setup key": "123456" });
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog.getByText("That is a code, which is valid for seconds.")).toBeVisible();
  await fill({ "Setup key": OTP_KEY });
  await dialog.getByLabel("Setup key").scrollIntoViewIfNeeded();
  await page.screenshot({ path: `${SHOTS}/p3s-two-factor-form.png` });
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();
  await expect(entry(page, "alice")).toContainText("with two-factor codes");

  for (let n = 1; n <= 2; n++) {
    await entry(page, "alice").getByRole("button", { name: /Check the sign-in/ }).click();
    await expect(entry(page, "alice").getByRole("button", { name: /Check the sign-in/ })).toHaveText("Checking");
    await expect(entry(page, "alice").getByRole("button", { name: /Check the sign-in/ })).toHaveText("Check sign-in", { timeout: 90_000 });
    await expect(entry(page, "alice")).toContainText("Worked");
    expect(planted.codesUsed).toBe(n);
  }
  // Nothing about the key comes back to the browser.
  await entry(page, "alice").getByRole("button", { name: /Edit/ }).click();
  await expect(dialog.getByLabel("Setup key")).toHaveValue("");
  expect(await page.content()).not.toContain(OTP_KEY);
  const [row] = await query<{ otp: string; settings: string }>("select i.otp_secret as otp, i.settings::text as settings from scan_identities i join projects p on p.id = i.project_id where p.name = $1 and i.label = 'alice'", [PROJECT]);
  expect(row?.otp).toMatch(/^v1:/);
  expect(row?.settings).not.toContain(OTP_KEY);
});

test("single sign-on in a window: cancelled keeps nothing, done keeps the session", async ({ page }) => {
  test.setTimeout(240_000);
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  // Cancelled and opened again, it has forgotten what was chosen.
  await dialog.getByRole("checkbox", { name: /authenticator app/ }).check();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog.getByRole("checkbox", { name: /authenticator app/ })).not.toBeChecked();
  await dialog.getByRole("combobox", { name: "How it signs in" }).click();
  await page.getByRole("option", { name: "By hand, in a browser window" }).click();
  for (const [label, value] of Object.entries({ Label: "bob", "Role (optional)": "user", "Sign-in address": "/sso", "Signed-in check": "/home" })) await dialog.getByLabel(label, { exact: true }).fill(value);
  await expect(dialog.getByLabel("Password", { exact: true })).toHaveCount(0);
  await page.screenshot({ path: `${SHOTS}/p3s-by-hand-form.png` });
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();

  const bob = entry(page, "bob");
  await bob.getByRole("button", { name: "Sign in by hand as bob" }).click();
  await expect(bob).toContainText("A browser window is open on this computer.", { timeout: 30_000 });
  await bob.getByRole("button", { name: "Cancel" }).click();
  await expect(bob.getByRole("button", { name: "Sign in by hand as bob" })).toBeVisible({ timeout: 30_000 });
  await expect(bob).toContainText("Not tried yet");

  const arrived = planted.bobArrived;
  await bob.getByRole("button", { name: "Sign in by hand as bob" }).click();
  await expect(bob.getByRole("button", { name: "I am signed in" })).toBeEnabled({ timeout: 30_000 });
  await expect.poll(() => planted.bobArrived, { timeout: 30_000 }).toBeGreaterThan(arrived);
  await page.screenshot({ path: `${SHOTS}/p3s-window-open.png`, fullPage: true });
  await bob.getByRole("button", { name: "I am signed in" }).click();
  await expect(bob).toContainText("Worked", { timeout: 90_000 });
  await page.screenshot({ path: `${SHOTS}/p3s-identities.png`, fullPage: true });
  expect(profiles()).toEqual([]);
});

test("a scan uses both, and does not open the link that says Delete", async ({ page }) => {
  test.setTimeout(15 * 60_000);
  const id = await startScan(page, TARGET);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 14 * 60_000 });
  const steps = await query<{ title: string; status: string; summary: string }>("select title, status, summary from scan_steps where scan_id = $1 and tool in ('sign-in', 'katana') order by position", [id]);
  for (const step of steps) expect(step.status, `${step.title}: ${step.summary}`).toBe("done");

  const seen = await proxyRequests(id);
  expect(seen.some((r) => r.path === "/orders" && r.decision === "allow")).toBe(true);
  expect(seen.filter((r) => r.path === "/o/7?x=1").every((r) => r.decision === "deny" && /its link says "Delete order"/.test(r.reason ?? ""))).toBe(true);
  expect(seen.some((r) => r.path === "/o/7?x=1")).toBe(true);
  expect(planted.deleted).toBe(0);

  const stored = await query<{ text: string }>(
    "select line as text from scan_step_logs where scan_id = $1 union all select coalesce(summary, '') from scan_steps where scan_id = $1 union all select e::text from exchanges e where e.scan_id = $1 union all select detail::text from audit_log",
    [id],
  );
  expect(stored.length).toBeGreaterThan(10);
  for (const secret of [OTP_KEY, ALICE_PASSWORD, planted.provider, ...planted.sessions.keys()]) expect(stored.some((row) => row.text.includes(secret))).toBe(false);
  expect(leftovers()).toBe("");
});
