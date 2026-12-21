import { expect, test } from "@playwright/test";
import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import * as schema from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { systemClock } from "@/lib/clock";
import { IMAGES } from "@/lib/docker/images";
import { saveIdentity } from "@/lib/identities/store";
import { paymentSecretsOf } from "@/lib/writes/payment";
import { PAY_USERS } from "../fixtures/pay-app.mjs";
import { ContainedGroup, docker } from "./contained";
import { checkContainment, createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, useProject } from "./helpers";

/**
 * Phase 6B, the settings of the payment checks through the interface, with real containers: the stand-in
 * provider under the name a Compose file would give it, and the fixed copy of the shop beside it, on a network
 * that leads nowhere. What is proven here is everything in front of the checks: what the form takes and
 * refuses, how the two secrets are kept, what a person is asked before a scan, and that the honest payment
 * then goes through, with both halves of its proof. The second and third test need the worker.
 */

const SHOTS = "screenshots/phase-6";
const PROJECT = "E2E Phase 6B payment settings";
const NAME = "Wren shop";
const GROUP = new ContainedGroup("qaphela-e2e-payset-net");
const SHOP = "qaphela-e2e-payset-shop";
const PROVIDER = "qaphela-e2e-payset-provider-1";
/** The name of the service, as Docker Compose gives one: an alias on the network, and not the name of the container. */
const SERVICE = "provider";
const BASE = `http://${SHOP}:8080`;
const KEY = "key-of-the-merchant-0002";
const SECRET = "secret-for-messages-0002";
const CONTROL = "control-token-qaphela-02";

const targetOf = async () => (await query<{ id: string; project: string }>("select t.id, t.project_id as project from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]))[0] ?? { id: "", project: "" };
const rowOf = async () => (await query<{ settings: schema.ScanConfig["paymentFlow"]; webhook_secret: string; control_token: string; updated_at: Date }>("select c.settings, c.webhook_secret, c.control_token, c.updated_at from payment_checks c join projects p on p.id = c.project_id where p.name = $1", [PROJECT]))[0];
const audited = async (action: string) => (await query<{ detail: Record<string, unknown> }>("select a.detail from audit_log a join projects p on p.id = a.project_id where p.name = $1 and a.action = $2 order by a.at", [PROJECT, action])).map((row) => row.detail);
/** Everything that is stored for the project, as text, to look for a secret in. */
const everythingStored = async () => {
  const tables = ["targets", "payment_checks", "scans", "scan_steps", "audit_log"];
  const rows = await Promise.all(tables.map((table) => query(`select t.* from ${table} t join projects p on p.id = t.project_id where p.name = $1`, [PROJECT])));
  const logs = await query("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id join scans c on c.id = s.scan_id join projects p on p.id = c.project_id where p.name = $1", [PROJECT]);
  return JSON.stringify([rows, logs]);
};

test.describe.configure({ mode: "serial" });
test.beforeAll(() => {
  GROUP.start();
  GROUP.run(PROVIDER, ["--network-alias", SERVICE, "-e", `STANDIN_API_KEY=${KEY}`, "-e", `STANDIN_WEBHOOK_SECRET=${SECRET}`, "-e", `STANDIN_CONTROL_TOKEN=${CONTROL}`, "-e", `STANDIN_PUBLIC_URL=http://${SERVICE}:8080`], IMAGES.payStandIn.ref);
  GROUP.fixture(SHOP, "contained-pay-app.mjs", "8080", JSON.stringify({ fixed: true, publicUrl: BASE, provider: { url: `http://${SERVICE}:8080`, key: KEY, secret: SECRET } }));
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(async () => {
  GROUP.stop();
  await removeProject(PROJECT);
});

test("the settings are confirmed through the form, which takes no real card, no real provider and shows no secret again", async ({ page }) => {
  test.setTimeout(3 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await registerTarget(page, { name: NAME, baseUrl: BASE, profile: "Recon" });
  const { id, project } = await targetOf();

  // Not disposable, and no container named: the checks cannot even be set up.
  await page.goto(`/targets/${id}/writes`);
  const panel = page.getByRole("region", { name: "Payment checks" });
  await expect(panel).toContainText("Not set up.");
  await expect(panel).toContainText("The target is not marked as disposable.");
  await expect(panel.getByRole("button", { name: "Set up payment checks" })).toHaveCount(0);

  await page.goto("/targets");
  await page.getByRole("button", { name: `Edit target ${NAME}` }).click();
  await page.getByRole("dialog").getByLabel("Docker container (optional)").fill(SHOP);
  await page.getByRole("dialog").getByRole("checkbox", { name: /holds only test data/ }).check();
  await page.getByRole("button", { name: "Save target" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();

  // Disposable now, and nobody to buy yet.
  await page.goto(`/targets/${id}/writes`);
  await expect(panel).toContainText("Add an identity first");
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

  await page.reload();
  await panel.getByRole("button", { name: "Set up payment checks" }).click();
  const dialog = page.getByRole("dialog", { name: "Payment checks" });
  const confirm = dialog.getByRole("button", { name: "Confirm payment checks" });
  const fill = async (fields: Record<string, string>) => {
    for (const [label, value] of Object.entries(fields)) await dialog.getByLabel(label, { exact: true }).fill(value);
  };
  // Only the two published numbers that pay can be chosen at all.
  await dialog.getByRole("combobox", { name: "Test card for the honest payment" }).click();
  await expect(page.getByRole("option")).toHaveText(["4242 4242 4242 4242 (test card, pays)", "5555 5555 5555 4444 (test card, pays)"]);
  await page.keyboard.press("Escape");
  await dialog.getByRole("combobox", { name: "Tries the buyer's order as" }).click();
  await page.getByRole("option", { name: "bob" }).click();
  await fill({
    Currency: "ZAR",
    "Make an order: POST to": "/api/orders",
    "Make an order: fields": '{"sku": "basic"}',
    "Amount field (optional)": "amount",
    "Currency field (optional)": "currency",
    "Ask to pay: POST to": "/api/orders/{order}/pay",
    "Read the order: GET": "/api/orders/{order}",
    "The provider's messages arrive at": "/webhooks/provider",
    "Return page (optional)": "/orders/{order}/return",
    "Balance: GET (optional)": "/api/wallet",
    "Ask for a voucher: POST to (optional)": "/api/vouchers/issue",
    "Refund an order: POST to (optional)": "/api/orders/{order}/refund",
    "Cancel an order: POST to (optional)": "/api/orders/{order}/cancel",
  });
  await fill({ "Use a voucher: POST to": "/api/vouchers/redeem" });
  await dialog.getByRole("checkbox").check();

  // A real provider, by any name with a dot, and this computer: refused, whatever else is right.
  for (const provider of ["https://api.stripe.com", "http://sandbox.payfast.co.za", "http://localhost:8080"]) {
    await fill({ "Stand-in provider": provider, "Secret for the messages": SECRET, "Token for the record": CONTROL });
    await dialog.getByRole("checkbox").check();
    await confirm.click();
    await expect(dialog.getByRole("alert")).toContainText(/named as a container beside the target|Enter the stand-in provider as http/);
  }
  await fill({ "Stand-in provider": `http://${SERVICE}:8080` });

  // A card number as the value of a field is refused, also a test number.
  await fill({ "Make an order: fields": '{"sku": "basic", "note": "4111 1111 1111 1111"}' });
  await dialog.getByRole("checkbox").check();
  await confirm.click();
  await expect(dialog.getByRole("alert")).toContainText("could be a card number");
  await fill({ "Make an order: fields": '{"sku": "basic"}' });

  // The secrets: too short, the same twice, and what is said about them never repeats them.
  await fill({ "Secret for the messages": "tooshort-secret", "Token for the record": CONTROL });
  await dialog.getByRole("checkbox").check();
  await confirm.click();
  await expect(dialog).toContainText("enter at least 16 characters");
  await fill({ "Secret for the messages": SECRET, "Token for the record": SECRET });
  await dialog.getByRole("checkbox").check();
  await confirm.click();
  await expect(dialog).toContainText("has to be another value than the secret for the messages");
  await fill({ "Token for the record": CONTROL });
  // Changing anything takes the tick away, and without it nothing is saved.
  await expect(dialog.getByRole("checkbox")).not.toBeChecked();
  await confirm.click();
  await expect(dialog).toContainText("Tick the box to confirm");
  expect(await rowOf()).toBeUndefined();
  for (const name of ["Secret for the messages", "Token for the record"]) await expect(dialog.getByLabel(name, { exact: true })).toHaveAttribute("type", "password");
  await page.screenshot({ path: `${SHOTS}/p6b-payment-form.png` });
  await dialog.getByRole("checkbox").check();
  await confirm.click();
  await expect(dialog).toBeHidden();

  await expect(panel.getByText("Confirmed", { exact: true })).toBeVisible();
  await expect(panel).toContainText("Saved, encrypted. They are not shown.");
  await expect(panel).toContainText("Ends in 4242");
  await expect(panel).toContainText("bob tries the order");
  // The containment was never checked, and the page says what a scan would do about that.
  await expect(panel).toContainText("A scan started now would not run them: containment is not checked.");
  await expect(panel).toContainText("A scan makes an honest payment at the stand-in first.");
  await page.screenshot({ path: `${SHOTS}/p6b-payment-panel.png`, fullPage: true });

  // Stored: the settings without a secret, and the two secrets as ciphertext that opens for this target and this stand-in.
  const row = await rowOf();
  expect(row?.settings).toMatchObject({ provider: `http://${SERVICE}:8080`, card: "4242424242424242", currency: "ZAR", webhook: "/webhooks/provider", voucher: { redeem: { fields: { code: "{code}" } } } });
  expect(row?.webhook_secret).toMatch(/^v1:/);
  expect(row?.control_token).toMatch(/^v1:/);
  expect(await paymentSecretsOf(db, id)).toEqual({ webhookSecret: SECRET, controlToken: CONTROL });
  for (const secret of [SECRET, CONTROL, KEY]) {
    expect(await everythingStored()).not.toContain(secret);
    expect(await page.content()).not.toContain(secret);
  }
  expect(await audited("payment_check.confirmed")).toEqual([expect.objectContaining({ provider: `http://${SERVICE}:8080`, cardLast4: "4242", secretsReplaced: true })]);
  expect(JSON.stringify(await audited("payment_check.confirmed"))).not.toContain("4242424242424242");

  // Opened again: the secrets are not filled in, and left empty they stay as they are. A change of the settings is saved.
  await panel.getByRole("button", { name: "Edit payment checks" }).click();
  for (const name of ["Secret for the messages", "Token for the record"]) await expect(dialog.getByLabel(name, { exact: true })).toHaveValue("");
  await expect(dialog.getByLabel("Stand-in provider", { exact: true })).toHaveValue(`http://${SERVICE}:8080`);
  await dialog.getByRole("combobox", { name: "Test card for the honest payment" }).click();
  await page.getByRole("option", { name: /^5555/ }).click();
  await dialog.getByRole("checkbox").check();
  await confirm.click();
  await expect(dialog).toBeHidden();
  await expect(panel).toContainText("Ends in 4444");
  const again = await rowOf();
  expect(again?.webhook_secret).toBe(row?.webhook_secret);
  expect(again?.updated_at.getTime()).toBeGreaterThan(row?.updated_at.getTime() ?? 0);
  expect(await paymentSecretsOf(db, id)).toEqual({ webhookSecret: SECRET, controlToken: CONTROL });
  expect((await audited("payment_check.confirmed")).at(-1)).toMatchObject({ cardLast4: "4444", secretsReplaced: false });

  // Another address of the stand-in: the saved secrets are bound to the old one, and have to be entered again.
  await panel.getByRole("button", { name: "Edit payment checks" }).click();
  await fill({ "Stand-in provider": `http://${PROVIDER}:8080` });
  await dialog.getByRole("checkbox").check();
  await confirm.click();
  await expect(dialog).toContainText("The address of the stand-in changed, so its secrets have to be entered again.");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  expect((await rowOf())?.settings?.provider).toBe(`http://${SERVICE}:8080`);
  expect(project).not.toBe("");
  await pool.end();
});

test("a scan asks for the payment checks only once the stand-in is in a containment that was checked", async ({ page }) => {
  test.setTimeout(8 * 60_000);
  const { id } = await targetOf();
  // Nothing else is confirmed on this target, and the containment is not checked: there is nothing to approve, and the page says why.
  await page.goto(`/targets/${id}`);
  await expect(page.getByText("It only reads: containment is not checked.")).toBeVisible();

  await checkContainment(page, id, "Verified");
  const [target] = await query<{ containment: { group: string[]; names?: Record<string, string> } }>("select containment from targets where id = $1", [id]);
  expect(target?.containment.group).toEqual([PROVIDER, SHOP]);
  // The name of the service leads to the container of the stand-in, which is how the settings name it.
  expect(target?.containment.names?.[SERVICE]).toBe(PROVIDER);

  await page.goto(`/targets/${id}/writes`);
  await expect(page.getByRole("region", { name: "Payment checks" })).not.toContainText("A scan started now would not run them");

  await page.goto(`/targets/${id}`);
  await page.getByRole("button", { name: `Scan ${NAME}`, exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "This scan can change the target" });
  const tests = dialog.getByRole("list", { name: "Tests that change something" });
  await expect(tests).toContainText("Payment checks");
  await expect(tests).toContainText(`at the stand-in provider http://${SERVICE}:8080, with the test card that ends in 4444`);
  await expect(tests).toContainText("No real card is used and no real money moves.");
  await expect(dialog.getByRole("list", { name: "What will not run" })).toHaveCount(0);
  await page.screenshot({ path: `${SHOTS}/p6b-payment-offer.png` });
  for (const box of await dialog.getByRole("checkbox").all()) await box.check();
  await dialog.getByRole("button", { name: "Run these tests" }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  const scanId = page.url().split("/").pop() ?? "";
  await expect(scanStatus(page)).toContainText("Done", { timeout: 6 * 60_000 });

  // Allowed, and the honest payment went through. The provider's message check held on the fixed copy, so no finding.
  const [step] = await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'payment-flow'", [scanId]);
  expect(step?.status, step?.summary).toBe("done");
  for (const text of ["The honest payment went through", "the test card that ends in 4444, 150.00 ZAR", "No real card was used and no real money moved.", `to the stand-in provider at http://${SERVICE}:8080, and none anywhere else.`, "The provider's message check:", "The amount check:", "The return page check:", "The same request twice at once:", "Whose order it is:", "do not cover every way a payment can go wrong"]) expect(step?.summary, text).toContain(text);
  const log = (await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool = 'egress-proxy'", [scanId])).map((row) => row.line).join("\n");
  expect(log).toContain(`Payment checks: allowed, with the stand-in provider at http://${SERVICE}:8080 on the network of the target.`);
  // The honest payment reports nothing, and the weakness checks found nothing on the fixed copy.
  expect(await query("select 1 from observations where scan_id = $1 and tool in ('payment-flow', 'payment-callbacks', 'payment-amount', 'payment-return', 'payment-race', 'payment-whose')", [scanId])).toEqual([]);
  const [{ flow } = { flow: null }] = await query<{ flow: { worked: boolean; baseline: object; standIn: object; callbacks: { check: string; outcome: string }[]; amounts: { check: string; outcome: string }[]; returns: { check: string; outcome: string }[]; races: { check: string; outcome: string }[]; whose: { check: string; outcome: string }[] } | null }>("select summary->'paymentFlow' as flow from scans where id = $1", [scanId]);
  expect(flow).toMatchObject({ worked: true, baseline: { amount: 15000, currency: "ZAR", cardLast4: "4444", messageStatus: 200 }, standIn: { merchant: 1, payer: 1, messages: 1 } });
  // Every forged message was refused on the fixed copy; idempotency is not tried without a top-up order in the settings.
  expect(Object.fromEntries((flow?.callbacks ?? []).map((one) => [one.check, one.outcome]))).toEqual({ unsigned: "sound", mismatched: "sound", tampered: "sound", old: "sound", twice: "unknown" });
  // The amount could not be set by the request, and what a message settles is compared with what was owed.
  expect(Object.fromEntries((flow?.amounts ?? []).map((one) => [one.check, one.outcome]))).toEqual({ "client-amount": "sound", "client-currency": "sound", "free-order": "sound", unchecked: "sound" });
  // Opening the return page did not mark the order paid.
  expect(Object.fromEntries((flow?.returns ?? []).map((one) => [one.check, one.outcome]))).toEqual({ "marks-paid": "sound" });
  // The same voucher and the same refund, sent a handful of times at once, each credited the wallet only once.
  expect(Object.fromEntries((flow?.races ?? []).map((one) => [one.check, one.outcome]))).toEqual({ voucher: "sound", refund: "sound" });
  // The second identity could not read, cancel or refund the buyer's order on the careful copy.
  expect(Object.fromEntries((flow?.whose ?? []).map((one) => [one.check, one.outcome]))).toEqual({ "other-read": "sound", "other-cancel": "sound", "other-refund": "sound" });
  // The same on the page of the scan, in a panel of its own.
  await page.reload();
  const panel = page.getByRole("region", { name: "Payment checks" });
  await expect(panel).toContainText(`at the stand-in provider http://${SERVICE}:8080 with a published test card`);
  await expect(panel).toContainText("the test card that ends in 4444, 150.00 ZAR");
  await expect(panel.getByRole("list", { name: "The proof" })).toContainText("The buyer read the order back as paid.");
  await expect(panel).toContainText("1 call of the application, 1 call of a payer and 1 message to the application");
  await expect(panel).toContainText("The provider's message check:");
  await expect(panel).toContainText("The amount check:");
  await expect(panel).toContainText("The return page check:");
  await expect(panel).toContainText("The same request twice at once:");
  await expect(panel).toContainText("Whose order it is:");
  await expect(panel).toContainText("do not cover every way a payment can go wrong");
  expect((await panel.innerText()).replace(/[\s-]/g, "")).not.toContain("5555555555554444");
  await page.screenshot({ path: `${SHOTS}/p6b-payment-panel.png`, fullPage: true });

  // The second half of the proof, from the stand-in itself: one payment, paid, and one message that the shop took.
  const record = JSON.parse(docker("exec", PROVIDER, "node", "-e", `fetch("http://127.0.0.1:8080/_standin/record", { headers: { "x-standin-control": "${CONTROL}" } }).then((r) => r.text()).then((t) => process.stdout.write(t))`)) as { payments: { status: string }[]; deliveries: object[]; calls: { as: string; path: string }[] };
  // Two payments were paid with the test card: the honest one, which the refund race then refunds, and a second
  // for the stranger's refund to be tried on. The other checks ask to pay and never pay, so the rest stay created.
  expect(record.payments).toContainEqual(expect.objectContaining({ status: "paid", amount: 15000, currency: "ZAR", card_last4: "4444" }));
  expect(record.payments.filter((one) => one.status === "paid")).toHaveLength(2);
  // The stand-in sent one message for each of the two. The forged messages went to the target, not through it.
  expect(record.deliveries).toMatchObject(Array(2).fill({ type: "payment.paid", to: `${BASE}/webhooks/provider`, status: 200 }));
  expect(record.calls.filter((one) => one.as === "refused")).toEqual([]);
  // And the first half, from the shop itself: the order the honest payment paid, refunded once by the twice-at-once
  // check, the second paid order still paid because the stranger's refund was refused, every forged message
  // refused, and nothing that must not happen.
  const shop = JSON.parse(docker("exec", SHOP, "node", "-e", `fetch("http://127.0.0.1:9900/").then((r) => r.text()).then((t) => process.stdout.write(t))`)) as { planted: object; orders: { owner: string; status: string; paid: number }[] };
  expect(shop.orders).toContainEqual(expect.objectContaining({ owner: "alice", status: "refunded", paid: 15000 }));
  expect(shop.orders.filter((one) => one.status === "paid")).toHaveLength(1);
  expect(shop.planted).toEqual({ paidWithoutPayment: [], believed: [], creditedTooMuch: 0, strangers: [] });

  // Every request that changed something was written down before it was sent. The honest payment's three were seen afterwards.
  const changes = await query<{ op: string; method: string; url: string; state: string; excerpt: string | null }>("select op, method, url, state, body_excerpt as excerpt from change_attempts where scan_id = $1 and kind = 'payment' order by created_at", [scanId]);
  expect(changes.slice(0, 3).map((one) => `${one.op} ${one.state}`)).toEqual(["order effect_verified", "ask-to-pay effect_verified", "pay effect_verified"]);
  expect(changes[0]).toMatchObject({ method: "POST", url: `${BASE}/api/orders`, excerpt: '{"sku":"basic"}' });
  expect(changes[2]?.url).toMatch(new RegExp(`^http://${SERVICE}:8080/pay/pay_[0-9a-f]+$`));
  expect(changes[2]?.excerpt).toBe("card=test card ending in 4444");
  // Five forged messages, all to the target's webhook, all written down before they were sent: four from the
  // provider's message check, and one from the amount check (a valid message naming an amount that is not owed).
  // Each change is in the ledger as what it is: the refunds, the cancel, the vouchers and the return page too,
  // which is opened by GET and written down first all the same.
  for (const op of ["refund", "cancel", "voucher", "return"]) expect(changes.some((one) => one.op === op), op).toBe(true);
  expect(changes.filter((one) => one.op === "return").map((one) => one.method)).toEqual(["GET"]);
  expect(changes.filter((one) => one.op === "ask-to-pay").every((one) => one.url.endsWith("/pay"))).toBe(true);
  const webhooks = changes.filter((one) => one.op === "webhook");
  expect(webhooks).toHaveLength(5);
  expect(webhooks.map((one) => `${one.method} ${one.url}`)).toEqual(Array(5).fill(`POST ${BASE}/webhooks/provider`));
  // From the proxy's own log: what the payment checks sent went to the shop and to the stand-in, and to nothing else.
  const own = (await proxyRequests(scanId)).filter((one) => one.kind === "payment" || one.kind === "provider");
  expect(own.filter((one) => one.decision !== "allow")).toEqual([]);
  expect([...new Set(own.map((one) => `${one.kind} ${one.host}`))].sort()).toEqual([`payment ${SHOP}`, `provider ${SERVICE}`]);
  expect(own.filter((one) => one.kind === "provider" && one.method === "POST")).toHaveLength(2);
  // No other host was let through by this scan at all.
  expect([...new Set((await proxyRequests(scanId)).filter((one) => one.decision === "allow").map((one) => one.host))].sort()).toEqual([SERVICE, SHOP].sort());
  // The test card is a setting, and no secret. Still, the ledger and the logs of the scan hold its last four digits only.
  const logged = JSON.stringify(await query("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1", [scanId]));
  for (const number of ["5555555555554444", "4242424242424242"]) expect(JSON.stringify(changes) + logged).not.toContain(number);

  const [approved] = (await audited("scan.changes_approved")).slice(-1);
  expect(approved).toMatchObject({ container: SHOP, paymentChecks: { provider: `http://${SERVICE}:8080` }, noRealData: true });
  for (const secret of [SECRET, CONTROL]) expect(await everythingStored()).not.toContain(secret);
  expect(leftovers()).toBe("");
});

test("without the stand-in on the network the payment checks are left out, and say so, in the offer and in the scan", async ({ page }) => {
  test.setTimeout(8 * 60_000);
  const { id } = await targetOf();
  // The stand-in is gone. What the shop calls a provider now leads nowhere, and could be anything.
  docker("rm", "-f", PROVIDER);
  await checkContainment(page, id, "Verified");
  await page.goto(`/targets/${id}/writes`);
  await expect(page.getByRole("region", { name: "Payment checks" })).toContainText(`A scan started now would not run them: the stand-in provider ${SERVICE} is not a container on a network of the target.`);

  // Nothing else is confirmed here, so there is nothing left to approve, and the scan only reads.
  await page.goto(`/targets/${id}`);
  await expect(page.getByText(`It only reads: the stand-in provider ${SERVICE} is not a container on a network of the target.`, { exact: false })).toBeVisible();
  await page.getByRole("button", { name: `Scan ${NAME}`, exact: true }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  const scanId = page.url().split("/").pop() ?? "";
  await expect(scanStatus(page)).toContainText("Done", { timeout: 6 * 60_000 });
  const [step] = await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'payment-flow'", [scanId]);
  expect(step?.status).toBe("skipped");
  expect(step?.summary).toContain("Nobody approved changes for this scan.");
  expect(leftovers()).toBe("");
});
