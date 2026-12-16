import { tmpdir } from "node:os";
import path from "node:path";
import { chromium, expect, type Page, test } from "@playwright/test";
import { systemClock } from "@/lib/clock";
import { otpCode, type OtpSettings, otpStep, readOtpKey } from "@/scanner-images/egress-proxy/otp";
import { createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * A real application, signed in: OWASP Juice Shop, in its local container. It takes long, so it runs
 * only when asked for, against a container that was just started (it forgets everything on a restart):
 *
 *   docker compose -f scanner-images/dev-targets/docker-compose.yml up -d --wait --force-recreate
 *   JUICE_PROFILE=Standard npx playwright test tests/e2e/juice-shop.spec.ts     (or Deep)
 */

const PROFILE = process.env.JUICE_PROFILE as "Standard" | "Deep" | undefined;
const BASE = "http://localhost:4380";
const PROJECT = `Juice Shop signed in, ${PROFILE}`;
const TARGET = "Juice Shop";
const PEOPLE = {
  gannet: { email: "gannet@juice.test", password: "Gannet-Pw-5518", text: "Gannet Pier 7315", name: "gannet-4482", product: 1 },
  curlew: { email: "curlew@juice.test", password: "Curlew-Pw-9027", text: "Curlew Sands 2640", name: "curlew-9913", product: 6 },
};
let key = "";

test.skip(!PROFILE, "Runs only with JUICE_PROFILE, see above.");
test.describe.configure({ mode: "serial" });
test.beforeEach(async ({ context }) => useProject(context, PROJECT));

async function call<T>(where: string, init: { method?: string; token?: string; body?: unknown } = {}): Promise<T> {
  const response = await fetch(BASE + where, { method: init.method ?? "GET", headers: { "content-type": "application/json", ...(init.token ? { authorization: `Bearer ${init.token}`, cookie: `token=${init.token}` } : {}) }, ...(init.body ? { body: JSON.stringify(init.body) } : {}) });
  const text = await response.text();
  if (!response.ok) throw new Error(`${where} answered ${response.status}: ${text.slice(0, 200)}`);
  return (text.startsWith("{") ? JSON.parse(text) : text) as T;
}

/** An account with an address, a user name and something in its basket, all its own and all made up. */
async function createAccount({ email, password, text, name, product }: (typeof PEOPLE)["gannet"]) {
  await call("/api/Users", { method: "POST", body: { email, password, passwordRepeat: password, securityQuestion: { id: 1 }, securityAnswer: "none" } });
  const { authentication } = await call<{ authentication: { token: string; bid: number } }>("/rest/user/login", { method: "POST", body: { email, password } });
  const { token, bid } = authentication;
  await call("/api/Addresss", { method: "POST", token, body: { country: "Testland", fullName: text, mobileNum: 5550100, zipCode: "0001", streetAddress: "1 Test Street", city: "Testville", state: "None" } });
  await call("/api/BasketItems", { method: "POST", token, body: { ProductId: product, BasketId: bid, quantity: 1 } });
  await call("/profile", { method: "POST", token, body: { username: name } });
  return token;
}

async function addIdentity(page: Page, label: keyof typeof PEOPLE, otp?: string) {
  const person = PEOPLE[label];
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: "How it signs in" }).click();
  await page.getByRole("option", { name: "JSON sign-in" }).click();
  if (otp) await dialog.getByRole("checkbox", { name: /authenticator app/ }).check();
  const fields = {
    Label: label, "Role (optional)": "customer", "Sign-in address": "/rest/user/login", "Username or email": person.email, Password: person.password, "Signed-in check": "/api/Addresss",
    "Private text (optional)": `${person.text}\n${person.name}`,
    ...(otp ? { "Setup key": otp, "Code field": "totpToken", "Code address (optional)": "/rest/2fa/verify" } : {}),
  };
  for (const [name, value] of Object.entries(fields)) await dialog.getByLabel(name, { exact: true }).fill(value);
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();
  const button = page.getByRole("button", { name: `Check the sign-in of ${label}` });
  await button.click();
  const entry = page.getByRole("region", { name: "Identities" }).getByRole("listitem").filter({ has: page.getByRole("heading", { name: label }) });
  await expect(entry).toContainText(/Worked|Failed/, { timeout: 120_000 });
  await expect(entry).toContainText("Worked");
}

/** What a person does with the recorder on: sign in, and look at their own things. */
async function recordSession(file: string) {
  const browser = await chromium.launch({ channel: "chrome" });
  const context = await browser.newContext({ recordHar: { path: file } });
  const page = await context.newPage();
  await page.goto(`${BASE}/#/login`);
  await page.getByRole("button", { name: "Close Welcome Banner" }).click();
  await page.locator("#email").fill(PEOPLE.curlew.email);
  await page.locator("#password").fill(PEOPLE.curlew.password);
  await page.locator("#loginButton").click();
  await page.waitForURL(/#\/search/);
  for (const place of ["basket", "address/saved", "order-history", "saved-payment-methods", "wallet"]) {
    await page.goto(`${BASE}/#/${place}`);
    await page.waitForLoadState("networkidle");
  }
  await context.close();
  await browser.close();
}

test("two accounts, one with two-factor codes, and a session recorded in Chrome", async ({ page }) => {
  test.setTimeout(5 * 60_000);
  await removeProject(PROJECT);
  const token = await createAccount(PEOPLE.gannet);
  await createAccount(PEOPLE.curlew);
  const setup = await call<{ secret: string; setupToken: string }>("/rest/2fa/status", { token });
  key = setup.secret;
  const settings = readOtpKey(key) as OtpSettings;
  await call("/rest/2fa/setup", { method: "POST", token, body: { password: PEOPLE.gannet.password, setupToken: setup.setupToken, initialToken: otpCode(settings, otpStep(settings, systemClock.now().getTime())) } });

  await createProject(page, PROJECT);
  await registerTarget(page, { name: TARGET, baseUrl: BASE, profile: PROFILE ?? "Standard", confirmDeep: PROFILE === "Deep" });
  await page.getByRole("link", { name: TARGET, exact: true }).click();
  await addIdentity(page, "gannet", key);
  await addIdentity(page, "curlew");

  const har = path.join(tmpdir(), "qaphela-juice.har");
  await recordSession(har);
  await page.locator("input[type=file]").setInputFiles(har);
  await page.getByRole("button", { name: "Import" }).click();
  await expect(page.getByRole("cell", { name: "Browser (HAR)" })).toBeVisible({ timeout: 30_000 });
  const kept = await query<{ text: string }>("select e::text as text from exchanges e join projects p on p.id = e.project_id where p.name = $1", [PROJECT]);
  expect(kept.length).toBeGreaterThan(10);
  for (const row of kept) expect(row.text).not.toMatch(/Curlew-Pw-9027|eyJ[\w-]{20,}/);
  await page.screenshot({ path: `screenshots/phase-3/p3j-target-${PROFILE}.png`, fullPage: true });
});

test("a scan signed in as both finishes, and shows what it found", async ({ page }) => {
  test.setTimeout(4 * 60 * 60_000);
  const id = await startScan(page, TARGET);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 4 * 60 * 60_000 });
  await page.screenshot({ path: `screenshots/phase-3/p3j-scan-${PROFILE}.png`, fullPage: true });
  for (const step of await query<{ title: string; status: string; summary: string }>("select title, status, summary from scan_steps where scan_id = $1 order by position", [id])) console.log(`${step.status}  ${step.title}: ${step.summary}`);
  for (const found of await query<{ t: string }>("select distinct f.severity || ' ' || o.rule_id || ' ' || (f.location->>'value') || ' seen as ' || coalesce(o.identity, 'visitor') as t from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access'", [id])) console.log(found.t);
  await page.goto(page.url().replace(/\/scans\/.*/, `/targets/${(await query<{ id: string }>("select target_id as id from scans where id = $1", [id]))[0]?.id}/access`));
  // The one question that matters is the first row.
  await expect(page.getByRole("row").nth(1)).toContainText("/rest/basket/{id}");
  await page.screenshot({ path: `screenshots/phase-3/p3j-access-${PROFILE}.png`, fullPage: true });

  // Any customer can open any basket in Juice Shop. Nothing in a basket says whose it is, so it is asked and not claimed.
  const [basketRow] = await query<{ asked: number }>("select (select count(*)::int from jsonb_array_elements(cells) c where (c->>'foreign')::boolean) as asked from access_routes where scan_id = $1 and route = '/rest/basket/{id}'", [id]);
  expect(basketRow?.asked).toBe(2);
  // Addresses are checked properly there, so nothing may be said about them.
  expect(await query("select 1 from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access' and f.location->>'value' like '%Addresss%'", [id])).toEqual([]);

  // Signed in, nothing but reads: the accounts are as they were.
  const { authentication } = await call<{ authentication: { token: string; bid: number } }>("/rest/user/login", { method: "POST", body: PEOPLE.curlew });
  const basket = await call<{ data: { Products: unknown[] } }>(`/rest/basket/${authentication.bid}`, { token: authentication.token });
  expect(basket.data.Products).toHaveLength(1);
  expect((await proxyRequests(id)).length).toBeGreaterThan(50);

  const stored = await query<{ text: string }>("select line as text from scan_step_logs where scan_id = $1 union all select e::text from exchanges e where e.scan_id = $1 union all select evidence::text from observations where scan_id = $1 union all select cells::text from access_routes where scan_id = $1", [id]);
  for (const secret of [key, PEOPLE.gannet.password, PEOPLE.curlew.password]) expect(stored.filter((row) => row.text.includes(secret))).toEqual([]);
  expect(leftovers()).toBe("");
});
