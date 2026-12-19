import { expect, type Page, test } from "@playwright/test";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import * as schema from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { systemClock } from "@/lib/clock";
import { saveIdentity } from "@/lib/identities/store";
import type { RecoveryFacts } from "@/scanner-images/egress-proxy/recovery-rules";
import { docker } from "./contained";
import { checkContainment, createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * An application that nobody here wrote: OWASP crAPI, in local containers without a way out. Its flaws
 * are listed by its authors, so this measures what Qaphela finds and what it misses. It takes long, so it
 * runs only when asked for:
 *
 *   docker compose -f scanner-images/dev-targets/crapi/docker-compose.yml up -d --wait
 *   CRAPI=1 npx playwright test tests/e2e/crapi.spec.ts
 *
 * Every account is made up and made by this test. Orders there are for play money.
 */

const CONTAINER = "qaphela-crapi-web";
const BASE = `http://${CONTAINER}`;
const MAILBOX = "http://qaphela-crapi-mail:8025";
const PROJECT = "crAPI";
const TARGET = "crAPI";
const RUN = systemClock.now().getTime().toString(36);
const person = (name: string, n: number) => ({ name: `${name}-${RUN}`, email: `${name}.${RUN}@example.com`, password: `Pw-${name}-71!x`, number: `${n}${String(systemClock.now().getTime()).slice(-9)}` });
const alice = person("alice", 1);
const bob = person("bob", 2);
const throwaway = person("throwaway", 3);
const second = person("second", 4);

let pool: Pool;
let db: NodePgDatabase<typeof schema>;
test.skip(!process.env.CRAPI, "Runs only with CRAPI=1, see above.");
test.describe.configure({ mode: "serial" });
test.beforeAll(() => {
  pool = new Pool({ connectionString: process.env.DATABASE_URL });
  db = drizzle(pool, { schema });
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => pool?.end());

type Json = Record<string, unknown>;
/** What each person's browser would have asked for, as a recorder keeps it. */
const recorded: Json[] = [];

/** Nothing of it is published, so the requests of this test are sent from its own web container. */
function ask(method: string, url: string, headers: Record<string, string> = {}, body?: unknown) {
  const said = docker("exec", CONTAINER, "curl", "-sS", "-X", method, ...Object.entries(headers).flatMap(([name, value]) => ["-H", `${name}: ${value}`]), ...(body ? ["-d", JSON.stringify(body)] : []), "-w", "\n%{http_code} %{content_type}", url);
  const end = said.lastIndexOf("\n");
  const [status = "0", ...type] = said.slice(end + 1).split(" ");
  return { status: Number(status), type: type.join(" "), text: said.slice(0, end) };
}

async function call<T>(method: string, path: string, options: { token?: string; body?: unknown } = {}): Promise<T> {
  const { text, ...response } = ask(method, BASE + path, { ...(options.body ? { "content-type": "application/json" } : {}), ...(options.token ? { authorization: `Bearer ${options.token}` } : {}) }, options.body);
  if (response.status < 200 || response.status > 299) throw new Error(`${method} ${path} answered ${response.status}: ${text.slice(0, 200)}`);
  if (method === "GET") {
    recorded.push({
      request: { method, url: BASE + path, headers: [] },
      response: { status: response.status, headers: [{ name: "content-type", value: response.type }], content: { mimeType: response.type, text } },
    });
  }
  return JSON.parse(text) as T;
}

async function signUp({ name, email, password, number }: typeof alice): Promise<string> {
  await call("POST", "/identity/api/auth/signup", { body: { email, name, number, password } });
  return (await call<{ token: string }>("POST", "/identity/api/auth/login", { body: { email, password } })).token;
}

/** A vehicle, an order and a service report, as crAPI's own page makes them. */
async function ownThings(who: typeof alice) {
  const token = await signUp(who);
  let text = "";
  await expect
    .poll(async () => {
      const found = JSON.parse(ask("GET", `${MAILBOX}/api/v1/search?query=${encodeURIComponent(`to:"${who.email}"`)}`).text) as { messages: { ID: string }[] };
      const [mail] = found.messages;
      if (!mail) return false;
      const full = JSON.parse(ask("GET", `${MAILBOX}/api/v1/message/${mail.ID}`).text) as { Text: string; HTML: string };
      text = (full.Text || full.HTML).replace(/<[^>]+>/g, " ").replace(/\*/g, "");
      return /VIN/.test(text);
    }, { timeout: 30_000 })
    .toBe(true);
  const vin = /VIN:\s*([A-Z0-9]{10,})/.exec(text)?.[1];
  const pincode = /Pincode:\s*(\d{4})/.exec(text)?.[1];
  await call("POST", "/identity/api/v2/vehicle/add_vehicle", { token, body: { pincode, vin } });
  const [vehicle] = await call<{ uuid: string }[]>("GET", "/identity/api/v2/vehicle/vehicles", { token });
  const place = await call<{ vehicleLocation: { latitude: string; longitude: string } }>("GET", `/identity/api/v2/vehicle/${vehicle?.uuid}/location`, { token });
  await call("GET", "/identity/api/v2/user/dashboard", { token });
  const order = await call<{ id: number }>("POST", "/workshop/api/shop/orders", { token, body: { product_id: 1, quantity: 1 } });
  await call("GET", `/workshop/api/shop/orders/${order.id}`, { token });
  await call("GET", "/workshop/api/shop/orders/all?limit=30&offset=0", { token });
  const made = await call<{ response_from_mechanic_api?: { id?: number } }>("POST", "/workshop/api/merchant/contact_mechanic", {
    token,
    body: { mechanic_code: "TRAC_JHN", problem_details: `Noise heard by ${who.name}`, vin, mechanic_api: "http://web/workshop/api/mechanic/receive_report", repeat_request_if_failed: false, number_of_repeats: 1 },
  });
  const report = made.response_from_mechanic_api?.id;
  if (report !== undefined) await call("GET", `/workshop/api/mechanic/mechanic_report?report_id=${report}`, { token });
  // A post in the forum shows its writer's vehicle to everybody: the first half of crAPI's first challenge.
  await call("POST", "/community/api/v2/community/posts", { token, body: { title: `Post of ${who.name}`, content: "Hello" } });
  await call("GET", "/community/api/v2/community/posts/recent?limit=30&offset=0", { token });
  await call("GET", "/workshop/api/shop/products", { token });
  console.log(`${who.name} is at ${JSON.stringify(place)}`);
  return { vehicle: vehicle?.uuid ?? "", order: order.id, report, secrets: [who.number, vin ?? "", `Noise heard by ${who.name}`, place.vehicleLocation.latitude] };
}

const things: Record<string, Awaited<ReturnType<typeof ownThings>>> = {};

async function setRecovery(page: Page, version: "v2" | "v3") {
  const region = page.getByRole("region", { name: "Account recovery" });
  await region.getByRole("button", { name: /account recovery$/ }).last().click();
  const dialog = page.getByRole("dialog");
  for (const [label, value] of [
    ["Throwaway account", throwaway.email],
    ["Second throwaway account (optional)", second.email],
    ["Mailbox", MAILBOX],
    ["Ask for a reset: POST to", "/identity/api/auth/forget-password"],
    ["Set the password: POST to", `/identity/api/auth/${version}/check-otp`],
    ["Set the password: fields", '{"email":"{email}","otp":"{token}","password":"{password}"}'],
  ] as const) await dialog.getByLabel(label, { exact: true }).fill(value);
  await dialog.getByRole("combobox", { name: "Where the message has the token" }).click();
  await page.getByRole("option", { name: "A number in the text" }).click();
  await dialog.getByRole("checkbox").check();
  await dialog.getByRole("button", { name: "Confirm recovery" }).click();
  await expect(dialog).toBeHidden();
}

test("two accounts with a vehicle, an order and a report each, and two that can be thrown away", async ({ page }) => {
  test.setTimeout(5 * 60_000);
  await removeProject(PROJECT);
  things.alice = await ownThings(alice);
  things.bob = await ownThings(bob);
  await signUp(throwaway);
  await signUp(second);

  await createProject(page, PROJECT);
  await registerTarget(page, { name: TARGET, baseUrl: BASE, profile: "Standard" });
  await page.getByRole("button", { name: `Edit target ${TARGET}` }).click();
  await page.getByRole("dialog").getByLabel("Docker container (optional)").fill(CONTAINER);
  await page.getByRole("dialog").getByRole("checkbox", { name: /holds only test data/ }).check();
  await page.getByRole("button", { name: "Save target" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  const [target] = await query<{ id: string }>("select t.id from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]);
  for (const who of [alice, bob]) {
    const saved = await saveIdentity(db, systemClock, {
      targetId: target?.id ?? "",
      userId: LOCAL_USER_ID,
      input: { label: who.name, role: "customer", kind: "json", username: who.email, loginPath: "/identity/api/auth/login", usernameField: "email", passwordField: "password", tokenField: "token", otp: false, otpSecret: "", otpField: "", otpPath: "", headerName: "", secret: who.password, checkPath: "/identity/api/v2/user/dashboard", checkText: "", avoidPaths: "", logoutPath: "", logoutMethod: "", // What is private here: a phone number, a VIN, what was told to the mechanic, and where the vehicle is.
        markers: (things[who === alice ? "alice" : "bob"]?.secrets ?? []).join("\n"), enabled: true, testAccount: true },
    });
    expect(saved.ok, JSON.stringify(saved)).toBe(true);
  }
  await page.goto(`/targets/${target?.id}`);
  await page.getByLabel("HAR file or saved Burp items").setInputFiles({ name: "crapi.har", mimeType: "application/json", buffer: Buffer.from(JSON.stringify({ log: { entries: recorded } })) });
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(page.getByRole("row", { name: /crapi\.har/ })).toBeVisible({ timeout: 30_000 });
  await page.goto(`/targets/${target?.id}/writes`);
  await setRecovery(page, "v2");
});

const recoveryOf = async (id: string) => (await query<{ summary: { recovery?: RecoveryFacts } }>("select summary from scans where id = $1", [id]))[0]?.summary.recovery;

async function report(id: string) {
  for (const step of await query<{ title: string; status: string; summary: string }>("select title, status, summary from scan_steps where scan_id = $1 order by position", [id])) console.log(`${step.status}  ${step.title}: ${step.summary}`);
  for (const found of await query<{ t: string }>("select distinct f.severity || ' ' || o.rule_id || ' ' || (f.location->>'value') || ' seen as ' || coalesce(o.identity, 'visitor') as t from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 order by 1", [id])) console.log(found.t);
  for (const row of await query<{ t: string }>("select route || ' ' || (select string_agg(coalesce(c->>'identity', c->>'label', '?') || '=' || coalesce(c->>'status', '') || case when (c->>'foreign')::boolean then ' foreign' else '' end, ', ') from jsonb_array_elements(cells) c) as t from access_routes where scan_id = $1 order by 1", [id])) console.log(`route ${row.t}`);
  for (const one of (await recoveryOf(id))?.results ?? []) console.log(`recovery ${one.check}: ${one.outcome}. ${one.detail}`);
}

test("a scan signed in as both, with the recovery that has no limit", async ({ page }) => {
  test.setTimeout(3 * 60 * 60_000);
  const [target] = await query<{ id: string }>("select t.id from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]);
  await checkContainment(page, target?.id ?? "", "Verified");
  const id = await startScan(page, TARGET, true);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 3 * 60 * 60_000 });
  await page.screenshot({ path: "screenshots/phase-3/p3k-crapi-scan.png", fullPage: true });
  await report(id);
  const places = (await query<{ place: string }>("select distinct f.location->>'value' as place from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'access'", [id])).map((row) => row.place).join("\n");
  // Challenges 1 and 2, and the order that anybody can read.
  expect.soft(places, "challenge 1, the vehicle of another").toContain("/location");
  expect.soft(places, "challenge 2, the report of another").toContain("mechanic_report");
  expect.soft(places, "the order of another").toContain("/shop/orders/");
  // Challenge 4 joined to challenge 1 (Phase 5): the forum hands every customer the identifier of the writer's vehicle,
  // and that identifier is what opens the vehicle. One proven path, made of what the scan itself saw.
  const links = await query<{ a: string; b: string; state: string; about: string }>(
    "select a.location->>'value' as a, b.location->>'value' as b, l.state, l.about from finding_links l join findings a on a.id = l.finding_id join findings b on b.id = l.related_finding_id where l.kind = 'leads_to' and a.target_id = $1",
    [target?.id],
  );
  const route = (url: string) => new URL(url).pathname.replace(/[0-9a-f-]{36}/g, "{id}");
  for (const link of links) console.log(`path  ${route(link.a)} > ${route(link.b)}  ${link.state}. ${link.about}`);
  expect.soft(links.map((link) => `${route(link.a)} > ${route(link.b)} ${link.state}`), "the vehicle id in the forum, joined to the vehicle").toContain("/community/api/v2/community/posts/recent > /identity/api/v2/vehicle/{id}/location proven");
  // Challenge 3: four figures, and as many attempts as anybody likes.
  const facts = await recoveryOf(id);
  expect.soft(facts?.worked, facts?.notes.join(" ")).toBe(true);
  expect.soft(facts?.results.find((one) => one.check === "guessing")?.outcome).toBe("weak");
  expect(leftovers()).toBe("");
});

test("the recovery that does limit attempts is not reported for it", async ({ page }) => {
  test.setTimeout(30 * 60_000);
  const [target] = await query<{ id: string }>("select t.id from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]);
  await page.goto("/targets");
  await page.getByRole("button", { name: `Edit target ${TARGET}` }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: "Profile" }).click();
  await page.getByRole("option", { name: "Recon" }).click();
  await page.getByRole("button", { name: "Save target" }).click();
  await expect(dialog).toBeHidden();
  await page.goto(`/targets/${target?.id}/writes`);
  await setRecovery(page, "v3");
  await checkContainment(page, target?.id ?? "", "Verified");
  const id = await startScan(page, TARGET, true);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  await report(id);
  const facts = await recoveryOf(id);
  expect.soft(facts?.worked, facts?.notes.join(" ")).toBe(true);
  expect.soft(facts?.results.find((one) => one.check === "guessing")?.outcome).toBe("sound");
  expect(leftovers()).toBe("");
});
