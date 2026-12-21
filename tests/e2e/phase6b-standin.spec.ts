import { randomUUID } from "node:crypto";
import { expect, test } from "@playwright/test";
import { systemClock } from "@/lib/clock";
import { verifyContainment } from "@/lib/containment/verify";
import { getDocker } from "@/lib/docker/client";
import { IMAGES } from "@/lib/docker/images";
import { cleanupScan } from "@/lib/docker/run";
import type { Call, Delivery, Payment } from "@/scanner-images/pay-standin/standin";
import { PAY_USERS, PRICES } from "../fixtures/pay-app.mjs";
import { ContainedGroup, docker } from "./contained";

/**
 * Phase 6B, the ground the payment checks stand on, with real containers and real networks: the
 * stand-in provider from its own image, and the known-answer shop beside it, on a network that leads
 * nowhere. No worker and no scan: this proves that the pair works where the checks will run, and that
 * Qaphela's own check of containment says yes to it.
 */

const GROUP = new ContainedGroup("qaphela-e2e-pay-net");
const SHOP = "qaphela-e2e-pay-shop";
const PROVIDER = "qaphela-e2e-pay-provider";
const KEY = "key-of-the-merchant-0001";
const SECRET = "secret-for-messages-0001";
const CONTROL = "control-token-qaphela-01";

/** Run a script with Node inside a container, and give what it printed. Everything it asks for stays on the network of the group. */
const inside = <T>(container: string, script: string): T => JSON.parse(docker("exec", container, "node", "--input-type=module", "-e", script)) as T;

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  GROUP.start();
  GROUP.run(PROVIDER, ["-e", `STANDIN_API_KEY=${KEY}`, "-e", `STANDIN_WEBHOOK_SECRET=${SECRET}`, "-e", `STANDIN_CONTROL_TOKEN=${CONTROL}`, "-e", `STANDIN_PUBLIC_URL=http://${PROVIDER}:8080`], IMAGES.payStandIn.ref);
  GROUP.fixture(SHOP, "contained-pay-app.mjs", "8080", JSON.stringify({ fixed: true, publicUrl: `http://${SHOP}:8080`, provider: { url: `http://${PROVIDER}:8080`, key: KEY, secret: SECRET } }));
  await expect
    .poll(() => {
      try {
        return inside<{ ok: boolean }>(SHOP, `const a = await fetch("http://${PROVIDER}:8080/_standin/health", { headers: { "x-standin-control": "${CONTROL}" } }); const b = await fetch("http://127.0.0.1:8080/"); console.log(JSON.stringify({ ok: a.ok && b.ok }));`).ok;
      } catch {
        return false;
      }
    }, { timeout: 60_000 })
    .toBe(true);
});
test.afterAll(() => GROUP.stop());

test("the stand-in does not start without settings of its own", () => {
  let said = "";
  try {
    docker("run", "--rm", "--network", "none", IMAGES.payStandIn.ref);
  } catch (error) {
    said = String((error as { stderr?: string }).stderr ?? error);
  }
  expect(said).toContain("The stand-in does not start with a default.");
});

test("an honest payment goes from the shop to the stand-in and back, and the stand-in's record shows every call", () => {
  const paid = inside<{ status: string; location: string; record: { calls: Call[]; deliveries: Delivery[]; payments: Payment[] } }>(
    SHOP,
    `
    const shop = "http://${SHOP}:8080";
    const json = (r) => r.json();
    const { token } = await fetch(shop + "/api/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "alice", password: ${JSON.stringify(PAY_USERS.alice.password)} }) }).then(json);
    const auth = { authorization: "Bearer " + token, "content-type": "application/json" };
    const order = await fetch(shop + "/api/orders", { method: "POST", headers: auth, body: JSON.stringify({ sku: "basic" }) }).then(json);
    const started = await fetch(shop + "/api/orders/" + order.id + "/pay", { method: "POST", headers: auth, body: "{}" }).then(json);
    const back = await fetch(started.pay_url, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "card=4242424242424242", redirect: "manual" });
    const after = await fetch(shop + "/api/orders/" + order.id, { headers: auth }).then(json);
    const record = await fetch("http://${PROVIDER}:8080/_standin/record", { headers: { "x-standin-control": "${CONTROL}" } }).then(json);
    console.log(JSON.stringify({ status: after.status, location: back.headers.get("location"), record }));
    `,
  );
  expect(paid.status).toBe("paid");
  expect(paid.location).toContain(`http://${SHOP}:8080/orders/`);
  expect(paid.record.payments).toMatchObject([{ amount: PRICES.basic, currency: "ZAR", status: "paid", card_last4: "4242" }]);
  expect(paid.record.deliveries).toMatchObject([{ type: "payment.paid", to: `http://${SHOP}:8080/webhooks/provider`, status: 200 }]);
  expect(paid.record.calls.filter((one) => one.as === "merchant" && one.method === "POST" && one.path === "/v1/payments" && one.status === 201)).toHaveLength(1);
  expect(JSON.stringify(paid.record)).not.toContain("4242424242424242");
});

test("neither of the two can reach anything outside, and Qaphela's own check of containment says yes to the pair", async () => {
  test.setTimeout(5 * 60_000);
  for (const container of [SHOP, PROVIDER]) {
    const out = inside<{ reached: boolean }>(container, `let reached = false; try { await fetch("http://1.1.1.1/", { signal: AbortSignal.timeout(4000) }); reached = true; } catch {} console.log(JSON.stringify({ reached }));`);
    expect(out.reached, container).toBe(false);
  }
  const runId = randomUUID();
  const dockerode = getDocker();
  try {
    const containment = await verifyContainment(dockerode, { container: SHOP, baseUrl: `http://${SHOP}:8080`, runId, now: systemClock.now() });
    expect(containment.checks.filter((one) => !one.ok), JSON.stringify(containment.checks)).toEqual([]);
    expect(containment.ok).toBe(true);
    expect(containment.group).toEqual([PROVIDER, SHOP]);
  } finally {
    await cleanupScan(runId, dockerode);
  }
});
