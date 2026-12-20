import { expect, test } from "@playwright/test";
import { createPaymentApp, NEW_HOST, OTHER_HOST, PLANTED_PAYMENT } from "../fixtures/payment-app.mjs";
import { createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 6B, the part that only reads, through the real interface, with the worker and Docker running.
 *
 * Kestrel is a small shop with payment pages (payment-app.mjs). The first scan must list the scripts
 * of each payment page and report exactly the planted answers. Then the shop is released again, with
 * a changed script and a new one of another party, and the second scan must say what changed.
 * Nothing but reads may reach the shop, and no other party may be asked for anything.
 */

const PROJECT = "E2E Phase 6B payment pages";
const PORT = 4495;
const shop = createPaymentApp();

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => shop.server.listen(PORT, "127.0.0.1", resolve));
});
test.afterAll(async () => {
  shop.server.closeAllConnections();
  shop.server.close();
  await removeProject(PROJECT);
});

interface Found extends Record<string, unknown> {
  id: string;
  rule: string;
  severity: string;
  confidence: string;
  location: { kind: string; value: string };
}
const foundBy = (scanId: string) =>
  query<Found>("select distinct f.id, o.rule_id as rule, f.severity, f.confidence, f.location from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'payment-pages'", [scanId]);
const said = (found: Found[]) => found.map((one) => `${new URL(one.location.value).pathname} ${one.rule} ${one.severity} ${one.confidence}`).sort();
const paymentOf = async (scanId: string) => (await query<{ payment: { pages: { url: string; why: string[]; scripts: { src: string | null; from: string; hash: string | null; unsteady?: boolean }[] }[]; read: number; compared: boolean } }>("select summary->'payment' as payment from scans where id = $1", [scanId]))[0]?.payment;

test("the scripts of each payment page are listed, and exactly the planted answers are reported", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Kestrel", baseUrl: `http://localhost:${PORT}`, profile: "Standard" });
  const scanId = await startScan(page, "Kestrel");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  expect(leftovers()).toBe("");

  const found = await foundBy(scanId);
  expect(said(found)).toEqual(PLANTED_PAYMENT.map((one) => `${one.path} ${one.rule} ${one.severity} ${one.confidence}`).sort());

  // The list is kept with the scan: three payment pages, and the page that is none is not among them.
  const payment = await paymentOf(scanId);
  expect(payment?.compared).toBe(false);
  expect(payment?.pages.map((one) => new URL(one.url).pathname).sort()).toEqual(["/checkout", "/checkout-safe", "/pay/1001"]);
  const checkout = payment?.pages.find((one) => one.url.endsWith("/checkout"));
  expect(checkout?.scripts.map((one) => one.from)).toEqual(["own", "provider", "other", "inline", "inline"]);
  expect(checkout?.scripts[0]?.hash).toMatch(/^[0-9a-f]{16}$/);
  expect(checkout?.scripts.filter((one) => one.from === "inline").map((one) => one.unsteady ?? false)).toEqual([false, true]);

  const step = (await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'payment-pages'", [scanId]))[0];
  expect(step?.status, step?.summary).toBe("done");
  expect(step?.summary).toContain("3 payment pages found");
  expect(step?.summary).toContain("No scan before this one kept such a list, so nothing was compared.");

  await page.goto(`/scans/${scanId}`);
  const list = page.getByRole("list", { name: "Payment pages and their scripts" });
  await expect(list.getByText(/\/checkout\. The page has a field for a card number or its security code\. The page loads a script of Stripe\./)).toBeVisible();
  await expect(list.getByText(`https://${OTHER_HOST}/tag.js: ${OTHER_HOST} serves it, and the page names no hash of it, so whoever serves it can change it and no browser would notice`).first()).toBeVisible();
  await expect(list.getByText("https://js.stripe.com/v3/: Stripe serves it")).toBeVisible();
  await expect(list.getByText("written in the page, and different on every load")).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-6/p6b-payment-scan.png", fullPage: true });

  // Nothing but reads reached the shop, and no other party was asked for its script.
  expect(shop.opened.filter((one) => !/^(GET|HEAD|OPTIONS) /.test(one))).toEqual([]);
  const asked = await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool = 'payment-pages'", [scanId]);
  expect(asked.map((one) => one.line).join("\n")).toContain("A payment page: ");
  const allowed = (await proxyRequests(scanId)).filter((one) => one.decision === "allow");
  expect(allowed.filter((one) => one.path === "/static/checkout.js" && one.method === "GET").length).toBeGreaterThan(0);
  expect(allowed.filter((one) => JSON.stringify(one).includes(OTHER_HOST))).toEqual([]);

  const loose = found.find((one) => one.rule === "payment-pages:script-not-pinned" && one.location.value.endsWith("/checkout"));
  await page.goto(`/findings/${loose?.id}`);
  await expect(page.getByText("A payment page loads a script that another party can change unseen").first()).toBeVisible();
  await expect(page.getByText(/read the HTML of the payment pages that the crawl reached, twice/)).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-6/p6b-payment-finding.png", fullPage: true });
});

test("after a release, the next scan says which scripts of the payment page changed", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await useProject(context, PROJECT);
  shop.set("released");
  const scanId = await startScan(page, "Kestrel");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  expect(leftovers()).toBe("");

  const found = await foundBy(scanId);
  const changed = found.filter((one) => one.rule === "payment-pages:scripts-changed");
  expect(changed.map((one) => [new URL(one.location.value).pathname, one.severity])).toEqual([["/checkout", "info"]]);
  // The other findings are the ones of the first scan, seen again.
  expect(said(found.filter((one) => one.rule !== "payment-pages:scripts-changed"))).toEqual(PLANTED_PAYMENT.map((one) => `${one.path} ${one.rule} ${one.severity} ${one.confidence}`).sort());
  expect((await paymentOf(scanId))?.compared).toBe(true);

  await page.goto(`/findings/${changed[0]?.id}`);
  await expect(page.getByText("The scripts of a payment page are not the ones of the scan before").first()).toBeVisible();
  await expect(page.getByText(new RegExp(`New since the scan before:[\\s\\S]*https://${NEW_HOST.replace(/\./g, "\\.")}/pixel\\.js`)).first()).toBeVisible();
  await expect(page.getByText(/Says something else than at the scan before:[\s\S]*\/static\/checkout\.js/).first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-6/p6b-payment-changed.png", fullPage: true });
  await page.goto(`/scans/${scanId}`);
  await expect(page.getByText("The list was compared with the one of the scan before.").first()).toBeVisible();
});
