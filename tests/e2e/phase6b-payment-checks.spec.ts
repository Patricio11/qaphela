import { expect, type Page, test } from "@playwright/test";
import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import * as schema from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { systemClock } from "@/lib/clock";
import { IMAGES } from "@/lib/docker/images";
import { saveIdentity } from "@/lib/identities/store";
import { confirmPayment } from "@/lib/writes/payment";
import { EMPTY_PAYMENT } from "@/lib/writes/payment-input";
import { PAY_USERS, PAY_WEAK } from "../fixtures/pay-app.mjs";
import { ContainedGroup, docker, insideJson } from "./contained";
import { checkContainment, createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, useProject } from "./helpers";

/**
 * Phase 6B, the payment checks on the copy of the shop with every planted case, with the worker and real
 * containers. The fixed copy is in phase6b-payment-settings.spec.ts, where the same scan reports nothing.
 *
 * Two things are proven here. A pair that has a route out is refused: nothing is ordered and nothing is paid.
 * And on a network that leads nowhere one scan finds all eleven planted cases, each by what the buyer reads back
 * and what the stand-in's own record holds, while the shop and the scan call nothing but each other and the
 * stand-in. That last part is read from Docker and from the three records there are (the proxy's, the
 * stand-in's and the shop's), and not from a capture of packets.
 */

const PROJECT = "E2E Phase 6B payment checks";
const NAME = "Wren shop, weak";
const GROUP = new ContainedGroup("qaphela-e2e-paychk-net");
const SHOP = "qaphela-e2e-paychk-shop";
const PROVIDER = "qaphela-e2e-paychk-provider";
const BASE = `http://${SHOP}:8080`;
const KEY = "key-of-the-merchant-0012";
const SECRET = "secret-for-messages-0012";
const CONTROL = "control-token-qaphela-12";
const TOOLS = ["payment-flow", "payment-callbacks", "payment-amount", "payment-return", "payment-race", "payment-whose"];
const RULES = ["payment-amount:client", "payment-amount:unchecked", "payment-callback:idempotency", "payment-callback:replay", "payment-callback:signature", "payment-race:refund", "payment-race:voucher", "payment-return:marks-paid", "payment-whose:other-cancel", "payment-whose:other-read", "payment-whose:other-refund"];

interface Record6B {
  payments: { status: string; amount: number }[];
  deliveries: { type: string; to: string; status: number }[];
  calls: { as: string; method: string; path: string }[];
}
interface Shop {
  planted: { paidWithoutPayment: string[]; believed: string[]; creditedTooMuch: number; strangers: string[] };
  orders: { owner: string; status: string }[];
}

const targetOf = async () => (await query<{ id: string }>("select t.id from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]))[0]?.id ?? "";
const recordOf = () => JSON.parse(docker("exec", PROVIDER, "node", "-e", `fetch("http://127.0.0.1:8080/_standin/record", { headers: { "x-standin-control": "${CONTROL}" } }).then((r) => r.text()).then((t) => process.stdout.write(t))`)) as Record6B;
const shopOf = () => insideJson<Shop>(SHOP, "http://127.0.0.1:9900/");
const stepOf = async (scanId: string) => (await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'payment-flow'", [scanId]))[0];

/** The pair, made again from nothing. `isolated`: false leaves the network its way to this computer. */
async function pair(isolated: boolean) {
  GROUP.start(isolated);
  GROUP.run(PROVIDER, ["-e", `STANDIN_API_KEY=${KEY}`, "-e", `STANDIN_WEBHOOK_SECRET=${SECRET}`, "-e", `STANDIN_CONTROL_TOKEN=${CONTROL}`, "-e", `STANDIN_PUBLIC_URL=http://${PROVIDER}:8080`], IMAGES.payStandIn.ref);
  GROUP.fixture(SHOP, "contained-pay-app.mjs", "8080", JSON.stringify({ weak: PAY_WEAK, publicUrl: BASE, provider: { url: `http://${PROVIDER}:8080`, key: KEY, secret: SECRET } }));
  await expect
    .poll(() => {
      try {
        return shopOf().orders.length;
      } catch {
        return -1;
      }
    }, { timeout: 60_000 })
    .toBe(0);
}

async function scan(page: Page, id: string, approve: boolean): Promise<string> {
  await page.goto(`/targets/${id}`);
  await page.getByRole("button", { name: `Scan ${NAME}`, exact: true }).click();
  if (approve) {
    const dialog = page.getByRole("dialog", { name: "This scan can change the target" });
    await expect(dialog.getByRole("list", { name: "Tests that change something" })).toContainText("Payment checks");
    for (const box of await dialog.getByRole("checkbox").all()) await box.check();
    await dialog.getByRole("button", { name: "Run these tests" }).click();
  }
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 8 * 60_000 });
  return page.url().split("/").pop() ?? "";
}

test.describe.configure({ mode: "serial" });
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(async () => {
  GROUP.stop();
  await removeProject(PROJECT);
});

test("a pair with a route out is refused: nothing is ordered, nothing is paid, and the stand-in is never called", async ({ page }) => {
  test.setTimeout(8 * 60_000);
  await removeProject(PROJECT);
  await pair(false);
  await createProject(page, PROJECT);
  await registerTarget(page, { name: NAME, baseUrl: BASE, profile: "Recon" });
  await page.getByRole("button", { name: `Edit target ${NAME}` }).click();
  await page.getByRole("dialog").getByLabel("Docker container (optional)").fill(SHOP);
  await page.getByRole("dialog").getByRole("checkbox", { name: /holds only test data/ }).check();
  await page.getByRole("button", { name: "Save target" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  const id = await targetOf();

  // The two accounts, and the settings with everything the eleven cases need: the same that the form saves.
  const pool = new Pool({ connectionString: process.env.DATABASE_URL });
  const db = drizzle(pool, { schema });
  for (const [label, user] of Object.entries(PAY_USERS)) {
    const saved = await saveIdentity(db, systemClock, {
      targetId: id,
      userId: LOCAL_USER_ID,
      input: { label, role: "user", kind: "json", username: label, loginPath: "/api/login", usernameField: "email", passwordField: "password", tokenField: "token", otp: false, otpSecret: "", otpField: "", otpPath: "", headerName: "", secret: user.password, checkPath: "/api/me", checkText: "", avoidPaths: "", logoutPath: "", logoutMethod: "", markers: "", enabled: true, testAccount: true },
    });
    expect(saved.ok, JSON.stringify(saved)).toBe(true);
  }
  const people = Object.fromEntries((await query<{ id: string; label: string }>("select id, label from scan_identities where target_id = $1", [id])).map((one) => [one.label, one.id]));
  const saved = await confirmPayment(
    db,
    systemClock,
    { targetId: id, userId: LOCAL_USER_ID },
    {
      ...EMPTY_PAYMENT,
      provider: `http://${PROVIDER}:8080`,
      ownerId: people.alice ?? "",
      otherId: people.bob ?? "",
      currency: "ZAR",
      orderPath: "/api/orders",
      orderFields: '{"sku": "basic"}',
      orderIdField: "id",
      amountField: "amount",
      currencyField: "currency",
      payPath: "/api/orders/{order}/pay",
      readPath: "/api/orders/{order}",
      webhookPath: "/webhooks/provider",
      returnPath: "/orders/{order}/return",
      walletPath: "/api/wallet",
      topupPath: "/api/orders",
      voucherIssuePath: "/api/vouchers/issue",
      voucherRedeemPath: "/api/vouchers/redeem",
      refundPath: "/api/orders/{order}/refund",
      cancelPath: "/api/orders/{order}/cancel",
    },
    { webhookSecret: SECRET, controlToken: CONTROL },
    true,
  );
  expect(saved, JSON.stringify(saved)).toMatchObject({ ok: true });
  await pool.end();

  // Internal, and it still reaches this computer through the gateway. That is a route out, and Qaphela says no.
  await checkContainment(page, id, "Not verified");
  await page.goto(`/targets/${id}/writes`);
  await expect(page.getByRole("region", { name: "Payment checks" })).toContainText("A scan started now would not run them");
  // Nothing to approve, so nothing is asked, and the step is left out.
  const scanId = await scan(page, id, false);
  expect(await stepOf(scanId)).toMatchObject({ status: "skipped", summary: expect.stringContaining("Nobody approved") });
  expect(await query("select 1 from change_attempts where scan_id = $1 and kind = 'payment'", [scanId])).toEqual([]);
  expect(await query("select 1 from observations where scan_id = $1 and tool = any($2)", [scanId, TOOLS])).toEqual([]);
  expect((await proxyRequests(scanId)).filter((one) => one.kind === "payment" || one.kind === "provider")).toEqual([]);
  // Both of the other records say the same: no order at the shop, and no call at all at the stand-in.
  expect(shopOf().orders).toEqual([]);
  expect(recordOf()).toMatchObject({ payments: [], deliveries: [], calls: [] });
  expect(leftovers()).toBe("");
});

test("on a network that leads nowhere one scan finds every planted case, and nothing but the shop and the stand-in is called", async ({ page }) => {
  test.setTimeout(12 * 60_000);
  const id = await targetOf();
  await pair(true);
  await checkContainment(page, id, "Verified");
  const scanId = await scan(page, id, true);

  const step = await stepOf(scanId);
  expect(step?.status, step?.summary).toBe("done");
  for (const text of ["The honest payment went through", "No real card was used and no real money moved.", `to the stand-in provider at http://${PROVIDER}:8080, and none anywhere else.`]) expect(step?.summary, text).toContain(text);

  // Every case was tried and every one is weak: none hides another.
  const [{ flow } = { flow: null }] = await query<{ flow: { worked: boolean; notes: string[] } & Record<"callbacks" | "amounts" | "returns" | "races" | "whose", { check: string; outcome: string; detail: string }[]> | null }>("select summary->'paymentFlow' as flow from scans where id = $1", [scanId]);
  expect(flow?.worked).toBe(true);
  expect(flow?.notes).toEqual([]);
  const cases = [...(flow?.callbacks ?? []), ...(flow?.amounts ?? []), ...(flow?.returns ?? []), ...(flow?.races ?? []), ...(flow?.whose ?? [])];
  expect(Object.fromEntries(cases.map((one) => [one.check, one.outcome]))).toEqual(Object.fromEntries(["unsigned", "mismatched", "tampered", "old", "twice", "client-amount", "free-order", "client-currency", "unchecked", "marks-paid", "voucher", "refund", "other-read", "other-cancel", "other-refund"].map((name) => [name, "weak"])));

  // The eleven findings, each verified, and the whose findings as access control.
  const found = await query<{ rule: string; tool: string }>("select rule_id as rule, tool from observations where scan_id = $1 and tool = any($2) order by rule_id", [scanId, TOOLS]);
  expect(found.map((one) => one.rule)).toEqual(RULES);
  const findings = await query<{ title: string; severity: string; category: string; verification: string }>("select f.title, f.severity, f.category, f.verification from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = any($2)", [scanId, TOOLS]);
  expect(findings).toHaveLength(RULES.length);
  expect(findings.every((one) => one.verification === "verified")).toBe(true);
  expect(findings.filter((one) => one.category === "access_control")).toHaveLength(3);

  // The shop's own count of what must not happen says the same, kind by kind.
  const shop = shopOf();
  expect(shop.planted.believed).toEqual(expect.arrayContaining(["missing", "wrong", "old", "twice"]));
  expect(shop.planted.strangers.map((one) => one.split(" ")[0]).sort()).toEqual(["cancel", "read", "refund"]);
  expect(shop.planted.paidWithoutPayment.length).toBeGreaterThan(0);
  expect(shop.planted.creditedTooMuch).toBeGreaterThan(0);

  // The stand-in's record: two payments with the test card and no more, one message for each, to the shop and
  // nowhere else, and no call that it refused.
  const record = recordOf();
  expect(record.payments.filter((one) => one.status === "paid")).toHaveLength(2);
  expect(record.deliveries.map((one) => `${one.type} ${one.to}`)).toEqual(Array(2).fill(`payment.paid ${BASE}/webhooks/provider`));
  expect(record.calls.filter((one) => one.as === "refused")).toEqual([]);

  // The ledger holds every change before it was sent, by what it is, the return page (a GET) included.
  const changes = await query<{ op: string; method: string; url: string }>("select op, method, url from change_attempts where scan_id = $1 and kind = 'payment' order by created_at", [scanId]);
  for (const op of ["order", "ask-to-pay", "pay", "webhook", "refund", "cancel", "voucher", "return"]) expect(changes.some((one) => one.op === op), op).toBe(true);
  expect(changes.every((one) => one.url.startsWith(`${BASE}/`) || one.url.startsWith(`http://${PROVIDER}:8080/pay/`))).toBe(true);
  expect(changes.filter((one) => one.method === "GET").map((one) => one.op)).toEqual(["return"]);

  // What the scan itself sent, from the proxy's own log: to the shop and to the stand-in, and to no other host.
  const sent = await proxyRequests(scanId);
  expect(sent.filter((one) => (one.kind === "payment" || one.kind === "provider") && one.decision !== "allow")).toEqual([]);
  expect([...new Set(sent.filter((one) => one.decision === "allow").map((one) => one.host))].sort()).toEqual([PROVIDER, SHOP].sort());

  // What the shop could have called, from Docker: it is on the one network, that network is internal, only the
  // shop and the stand-in are left on it, and from inside the shop an address outside does not answer.
  expect(Object.keys(JSON.parse(docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", SHOP)) as object)).toEqual([GROUP.name]);
  const [network] = JSON.parse(docker("network", "inspect", GROUP.name)) as { Internal: boolean; Containers: Record<string, { Name: string }> }[];
  expect(network?.Internal).toBe(true);
  expect(Object.values(network?.Containers ?? {}).map((one) => one.Name).sort()).toEqual([PROVIDER, SHOP].sort());
  const out = docker("exec", SHOP, "node", "-e", `fetch("http://1.1.1.1/", { signal: AbortSignal.timeout(4000) }).then(() => process.stdout.write("reached"), () => process.stdout.write("not reached"))`);
  expect(out).toBe("not reached");

  // No secret and no card number in anything that is stored of the scan.
  const stored = JSON.stringify([changes, found, flow, await query("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1", [scanId])]);
  for (const secret of [SECRET, CONTROL, KEY, "4242424242424242"]) expect(stored).not.toContain(secret);

  // The findings that are faults of one piece of code name each other, and none goes behind another: the four of
  // the handler of the provider's message (twelve links), the two refunds (two), and the three of whose order it is (six).
  const links = await query<{ one: string; other: string; about: string }>(
    "select (select o.rule_id from observations o where o.finding_id = l.finding_id limit 1) as one, (select o.rule_id from observations o where o.finding_id = l.related_finding_id limit 1) as other, l.about from finding_links l join findings f on f.id = l.finding_id where f.target_id = $1 and l.kind = 'fixed_together'",
    [id],
  );
  expect(links).toHaveLength(20);
  const named = (rule: string) => links.filter((one) => one.one === rule).map((one) => one.other).sort();
  expect(named("payment-callback:signature")).toEqual(["payment-amount:unchecked", "payment-callback:idempotency", "payment-callback:replay"]);
  expect(named("payment-race:refund")).toEqual(["payment-whose:other-refund"]);
  expect(named("payment-whose:other-refund")).toEqual(["payment-race:refund", "payment-whose:other-cancel", "payment-whose:other-read"]);
  for (const alone of ["payment-amount:client", "payment-return:marks-paid", "payment-race:voucher"]) expect(named(alone)).toEqual([]);
  expect(await query("select 1 from finding_links l join findings f on f.id = l.finding_id where f.target_id = $1 and l.kind in ('duplicates', 'correlates')", [id])).toEqual([]);
  expect(leftovers()).toBe("");
});

test("a payment finding names the findings it is repaired with, and is tested again alone only after a yes", async ({ page }) => {
  test.setTimeout(12 * 60_000);
  const id = await targetOf();
  const [{ findingId } = { findingId: "" }] = await query<{ findingId: string }>('select f.id as "findingId" from findings f join observations o on o.finding_id = f.id where f.target_id = $1 and o.rule_id = $2 limit 1', [id, "payment-race:refund"]);
  expect(findingId).not.toBe("");
  const paidBefore = recordOf().payments.filter((one) => one.status === "paid").length;

  await page.goto(`/findings/${findingId}`);
  const together = page.getByRole("region", { name: "Repaired together with" });
  await expect(together).toContainText("One account can refund another's order into its own wallet");
  await expect(together).toContainText("Both are in the code that refunds an order.");
  await expect(together.getByRole("link")).toHaveCount(1);

  // The page says what the retest does, and that it asks first.
  const panel = page.getByRole("region", { name: "Retest", exact: true });
  await expect(panel).toContainText("signs in as alice and bob and crawls as each of them, and runs the step payment-flow.");
  await expect(panel).toContainText("The payment checks run whole, as in a scan");
  await expect(panel).toContainText("It changes the target, so it asks for your approval first, as a scan does.");
  const dialog = page.getByRole("dialog", { name: "This retest changes the target" });
  await panel.getByRole("button", { name: "Test this finding again" }).click();
  await expect(dialog.getByRole("list", { name: "Tests that change something" })).toContainText("Payment checks");
  // Without both boxes nothing is queued, and nothing is paid.
  await dialog.getByRole("button", { name: "Do not test again" }).click();
  await expect(dialog).toBeHidden();
  expect(await query("select 1 from scans s join targets t on t.id = s.target_id where t.id = $1 and s.kind = 'retest'", [id])).toEqual([]);
  expect(recordOf().payments.filter((one) => one.status === "paid")).toHaveLength(paidBefore);

  // With the yes: the crawl, the two sign-ins and the payment checks, and no other step.
  await panel.getByRole("button", { name: "Test this finding again" }).click();
  for (const box of await dialog.getByRole("checkbox").all()) await box.check();
  await dialog.getByRole("button", { name: "Run these tests" }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  const retestId = page.url().split("/").pop() ?? "";
  await expect(scanStatus(page)).toContainText("Done", { timeout: 8 * 60_000 });
  const steps = await query<{ tool: string; status: string; summary: string }>("select tool, status, summary from scan_steps where scan_id = $1 order by position", [retestId]);
  expect([...new Set(steps.map((step) => step.tool))]).toEqual(["egress-proxy", "httpx", "katana", "sign-in", "payment-flow"]);
  const step = steps.find((one) => one.tool === "payment-flow");
  expect(step?.status, step?.summary).toBe("done");

  // It ran whole: the honest payment again, and every finding of the step was seen again, this one among them.
  expect(recordOf().payments.filter((one) => one.status === "paid")).toHaveLength(paidBefore + 2);
  expect((await query<{ rule: string }>("select rule_id as rule from observations where scan_id = $1 and tool = any($2) order by rule_id", [retestId, TOOLS])).map((one) => one.rule)).toEqual(RULES);
  expect(await query("select 1 from observations where scan_id = $1 and finding_id = $2", [retestId, findingId])).not.toEqual([]);
  const [started] = await query<{ detail: { steps: string[]; changesTheTarget: string[]; identities: string[] } }>("select detail from audit_log where action = 'retest.started' and subject_id = $1", [findingId]);
  expect(started?.detail).toMatchObject({ steps: ["payment-flow"], changesTheTarget: ["payment-flow"], identities: ["alice", "bob"] });
  const [approved] = await query<{ detail: { retestOf: string; paymentChecks: { provider: string }; noRealData: boolean } }>("select detail from audit_log where action = 'scan.changes_approved' and subject_id = $1", [retestId]);
  expect(approved?.detail).toMatchObject({ retestOf: findingId, paymentChecks: { provider: `http://${PROVIDER}:8080` }, noRealData: true });
  // The proxy's own log of the retest: the shop and the stand-in, and no other host.
  const sent = await proxyRequests(retestId);
  expect([...new Set(sent.filter((one) => one.decision === "allow").map((one) => one.host))].sort()).toEqual([PROVIDER, SHOP].sort());

  await page.goto(`/findings/${findingId}`);
  await expect(panel).toContainText("Seen again: the finding is still there.");
  // The links hold after the retest too: it saw both findings of the pair.
  await expect(together).toContainText("One account can refund another's order into its own wallet");
  expect(leftovers()).toBe("");
});
