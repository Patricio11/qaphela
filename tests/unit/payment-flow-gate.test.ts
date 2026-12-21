import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { ScanConfig, TargetSnapshot } from "@/db/schema";
import { approvalProblem, approve, type ChangePlan, paymentContainmentProblem, planDigest } from "@/lib/containment/approval";
import { paymentWords } from "@/lib/containment/check";
import type { Containment } from "@/lib/containment/rules";
import { planFor } from "@/lib/scan/plan";
import { EMPTY_PAYMENT, paymentInputOf, paymentOf } from "@/lib/writes/payment-input";
import { containerProblem, type KnownIdentity, NOT_A_CONTAINER, ONLY_DISPOSABLE, paymentProblemOn, paymentRefusal, standInProblem } from "@/lib/writes/payment-permission";
import { openPaymentSecrets, paymentContext, sealPaymentSecrets, secretsProblem } from "@/lib/writes/payment-secrets";
import { NOT_DISPOSABLE, type WriteTarget } from "@/lib/writes/permission";
import { VaultError } from "@/lib/vault";
import { isPublishedTestCard, looksLikeCard, type PaymentFlowConfig, paymentPaths, paymentProblem, PUBLISHED_TEST_CARDS, secretProblem, SECRET_MIN } from "@/scanner-images/egress-proxy/payment-rules";
import { TEST_CARDS } from "@/scanner-images/pay-standin/standin";

/**
 * Phase 6B, everything in front of the payment checks: what their settings may be, where they may run, how the
 * two secrets of the stand-in are kept, and what a person's yes to one scan is bound to. No check runs here.
 */

const ALICE = "11111111-1111-4111-8111-111111111111";
const BOB = "22222222-2222-4222-8222-222222222222";
const TARGET_ID = "33333333-3333-4333-8333-333333333333";

/** The settings for the known-answer shop (tests/fixtures/pay-app.mjs) beside the stand-in. */
const config: PaymentFlowConfig = {
  provider: "http://provider:8080",
  card: "4242424242424242",
  owner: ALICE,
  other: BOB,
  currency: "ZAR",
  order: { path: "/api/orders", type: "json", fields: { sku: "basic" }, idField: "id" },
  amountField: "amount",
  currencyField: "currency",
  pay: { path: "/api/orders/{order}/pay", urlField: "pay_url" },
  read: { path: "/api/orders/{order}", statusField: "status", paid: "paid" },
  webhook: "/webhooks/provider",
  returnPath: "/orders/{order}/return",
  wallet: { path: "/api/wallet", field: "balance" },
  voucher: { issuePath: "/api/vouchers/issue", codeField: "code", redeem: { path: "/api/vouchers/redeem", type: "json", fields: { code: "{code}" } } },
  refundPath: "/api/orders/{order}/refund",
  cancelPath: "/api/orders/{order}/cancel",
};
const withConfig = (over: object): PaymentFlowConfig => ({ ...config, ...over }) as PaymentFlowConfig;
/** The same shop, with a top-up order so the same provider's message twice can be judged against the balance. */
const withTopup: PaymentFlowConfig = { ...config, topup: { path: "/api/topups", type: "json", fields: { sku: "topup" }, idField: "id" } };

const confirmedAt = new Date("2026-12-21T08:00:00.000Z");
const target: WriteTarget = { baseUrl: "http://shop:8080", scope: { origins: [{ host: "shop", port: 8080 }], pathPrefixes: ["/"] } as WriteTarget["scope"], disposableConfirmedAt: confirmedAt, containerName: "shop" };
const people: KnownIdentity[] = [
  { id: ALICE, enabled: true },
  { id: BOB, enabled: true },
];
const at = new Date("2026-12-21T09:00:00.000Z");
const contained = (over: Partial<Containment> = {}): Containment => ({ ok: true, at: at.toISOString(), container: "shop", group: ["provider", "shop"], checks: [{ id: "container", ok: true, detail: "It runs." }], fingerprint: "f".repeat(64), ...over });

describe("the settings of the payment checks", () => {
  it("are taken for the known-answer shop", () => {
    expect(paymentProblem(config)).toBeNull();
    expect(paymentProblem(withConfig({ other: undefined, amountField: undefined, currencyField: undefined, returnPath: undefined, wallet: undefined, voucher: undefined, refundPath: undefined, cancelPath: undefined }))).toBeNull();
  });

  it("know the same test card numbers as the stand-in, and no other", () => {
    expect(PUBLISHED_TEST_CARDS).toEqual(TEST_CARDS);
    for (const card of Object.keys(TEST_CARDS)) expect(isPublishedTestCard(card), card).toBe(true);
    expect(isPublishedTestCard("4242 4242 4242 4242")).toBe(true);
    expect(isPublishedTestCard("4242-4242-4242-4242")).toBe(true);
  });

  it("take no card number but a published test number", () => {
    // Numbers that pass the check digit of a card, a published one with a digit changed, and ones that are no number.
    for (const card of ["4111111111111111", "4012888888881881", "5105105105105100", "378282246310005", "4242424242424241", "424242424242424", "42424242424242424", "", "card", "4242424242424242 4242424242424242"]) {
      expect(isPublishedTestCard(card), card).toBe(false);
      expect(paymentProblem(withConfig({ card })), card).toContain("Only the published test card numbers are taken");
    }
    for (const card of [undefined, null, 4242424242424242, ["4242424242424242"]]) expect(paymentProblem(withConfig({ card })), String(card)).toContain("Only the published test card numbers are taken");
  });

  it("need a test card that pays for the honest payment", () => {
    expect(paymentProblem(withConfig({ card: "4000000000000002" }))).toContain("needs a test card that pays");
    expect(paymentProblem(withConfig({ card: "5555 5555 5555 4444" }))).toBeNull();
  });

  it("take no card number as the value of a field, not even a published one", () => {
    for (const value of ["4111111111111111", "4111 1111 1111 1111", "4242424242424242", 4111111111111111, "5105-1051-0510-5100"]) {
      expect(looksLikeCard(value), String(value)).toBe(true);
      expect(paymentProblem(withConfig({ order: { ...config.order, fields: { sku: "basic", note: value } } })), String(value)).toContain("could be a card number");
      expect(paymentProblem(withConfig({ voucher: { ...config.voucher, redeem: { ...config.voucher?.redeem, fields: { code: "{code}", extra: value } } } })), String(value)).toContain("could be a card number");
    }
    for (const value of ["basic", 15000, "2026-12-21", true, null]) expect(looksLikeCard(value), String(value)).toBe(false);
  });

  it("take the stand-in only as a container beside the target", () => {
    for (const provider of ["https://api.stripe.com", "http://api.stripe.com", "http://sandbox.payfast.co.za", "http://provider.internal:8080", "http://localhost:8080", "http://127.0.0.1:8080", "http://10.0.0.5:8080", "http://[::1]:8080", "http://host.docker.internal:8080"]) {
      expect(paymentProblem(withConfig({ provider })), provider).toMatch(/named as a container beside the target|Enter the stand-in provider as http/);
    }
    for (const provider of ["https://provider:8080", "http://provider:8080/v1", "http://user:pw@provider:8080", "provider:8080", "", "http://provider:8080?x=1"]) expect(paymentProblem(withConfig({ provider })), provider).not.toBeNull();
    expect(paymentProblem(withConfig({ provider: "http://pay-standin:8080" }))).toBeNull();
  });

  it("take plain paths only, with the order where it belongs", () => {
    const bad: [object, string][] = [
      [{ webhook: "/webhooks/provider?x=1" }, "plain path"],
      [{ webhook: "//evil.example/hook" }, "plain path"],
      [{ webhook: "http://evil.example/hook" }, "plain path"],
      [{ webhook: "/webhooks/../admin" }, "plain path"],
      [{ webhook: "/webhooks/{order}" }, "cannot hold {order}"],
      [{ pay: { ...config.pay, path: "/api/orders/pay" } }, "name the order once"],
      [{ read: { ...config.read, path: "/api/orders/{order}/{order}" } }, "name the order once"],
      [{ read: { ...config.read, path: "/api/orders/{id}" } }, "plain path"],
      [{ returnPath: "/orders/return" }, "name the order once"],
      [{ refundPath: "/api/orders/%7Border%7D/refund" }, "plain path"],
      [{ order: { ...config.order, path: "/api/orders/{order}" } }, "cannot hold {order}"],
      [{ wallet: { path: "/api/wallet", field: "bal ance" } }, "name of one field"],
      [{ order: { ...config.order, idField: "__proto__" } }, "name of one field"],
      [{ currency: "zar" }, "three capital letters"],
      [{ currency: "RAND" }, "three capital letters"],
      [{ other: ALICE }, "another one than the buyer"],
      [{ owner: "" }, "identity that buys"],
      [{ amountField: "amount", currencyField: "amount" }, "two fields"],
    ];
    for (const [over, says] of bad) expect(paymentProblem(withConfig(over)), JSON.stringify(over)).toContain(says);
  });

  it("take fixed values only, and none that is never sent", () => {
    const order = (fields: object) => paymentProblem(withConfig({ order: { ...config.order, fields } }));
    expect(order({})).toContain("between 1 and 20 fields");
    expect(order({ sku: ["basic"] })).toContain("holds a list or an object");
    expect(order({ sku: "{code}" })).toContain("short fixed value");
    expect(order({ sku: "basic", password: "x" })).toContain("holds a secret");
    expect(order({ sku: "basic", role: "admin" })).toContain("decides what somebody may do");
    expect(order({ sku: "basic", email: "a@b.example" })).toContain("cannot have a fixed value");
    expect(order({ sku: "basic", callback: "https://evil.example/" })).toContain("cannot have a fixed value");
    // A field of an order is about a payment by its nature.
    expect(order({ sku: "basic", payment: "provider" })).toBeNull();
    expect(paymentProblem(withConfig({ order: { ...config.order, type: "xml" } }))).toContain("JSON or as a form");
  });

  it("ask for the balance where a voucher or a refund is to be judged, and for {code} in the voucher", () => {
    expect(paymentProblem(withConfig({ wallet: undefined }))).toContain("cannot be judged without the balance");
    expect(paymentProblem(withConfig({ wallet: undefined, voucher: undefined }))).toContain("A refund cannot be judged without the balance");
    expect(paymentProblem(withConfig({ voucher: { ...config.voucher, redeem: { path: "/api/vouchers/redeem", type: "json", fields: { code: "WREN-1" } } } }))).toContain("one field has to be {code}");
  });

  it("name every path, for the scope", () => {
    expect(paymentPaths(config)).toEqual(["/api/orders", "/api/orders/1/pay", "/api/orders/1", "/webhooks/provider", "/orders/1/return", "/api/wallet", "/api/vouchers/issue", "/api/vouchers/redeem", "/api/orders/1/refund", "/api/orders/1/cancel"]);
    // A top-up order adds its own path, after the order it is made like.
    expect(paymentPaths(withTopup)).toEqual(["/api/orders", "/api/topups", "/api/orders/1/pay", "/api/orders/1", "/webhooks/provider", "/orders/1/return", "/api/wallet", "/api/vouchers/issue", "/api/vouchers/redeem", "/api/orders/1/refund", "/api/orders/1/cancel"]);
  });

  it("take a top-up order only with the balance, and carry it through the dialog and back", () => {
    expect(paymentProblem(withTopup)).toBeNull();
    expect(paymentProblem(withConfig({ topup: withTopup.topup, wallet: undefined, voucher: undefined, refundPath: undefined }))).toContain("A top-up cannot be judged without the balance");
    expect(paymentOf(paymentInputOf(withTopup))).toEqual({ ok: true, config: withTopup });
  });

  it("go through their dialog and back unchanged", () => {
    const back = paymentOf(paymentInputOf(config));
    expect(back).toEqual({ ok: true, config });
    const small = withConfig({ other: undefined, amountField: undefined, currencyField: undefined, returnPath: undefined, wallet: undefined, voucher: undefined, refundPath: undefined, cancelPath: undefined });
    expect(paymentOf(paymentInputOf(small))).toEqual({ ok: true, config: JSON.parse(JSON.stringify(small)) as PaymentFlowConfig });
    expect(paymentOf({ ...paymentInputOf(config), orderFields: "[1]" })).toEqual({ ok: false, fieldErrors: { orderFields: expect.stringContaining("one JSON object") as string } });
    // The dialog starts with a published test card, and an empty one is not a valid setting.
    expect(isPublishedTestCard(EMPTY_PAYMENT.card)).toBe(true);
    const empty = paymentOf(EMPTY_PAYMENT);
    expect(empty.ok && paymentProblem(empty.config)).toBeTruthy();
  });
});

describe("where the payment checks may run", () => {
  it("is a disposable target that is a container, with the stand-in beside it", () => {
    expect(paymentProblemOn(target, config, people)).toBeNull();
  });

  it("is no target that is not marked as disposable", () => {
    const said = paymentProblemOn({ ...target, disposableConfirmedAt: null }, config, people);
    expect(said).toContain(NOT_DISPOSABLE);
    expect(said).toContain(ONLY_DISPOSABLE);
  });

  it("is no target that is not a container reached by its name, also when it is disposable", () => {
    const local = (baseUrl: string, host: string, containerName: string | null = null): WriteTarget => ({ ...target, baseUrl, containerName, scope: { ...target.scope, origins: [{ host, port: 8080 }] } as WriteTarget["scope"] });
    // On this computer or a private address the write tests may run. These may not: such a target can have a route out.
    for (const one of [local("http://localhost:8080", "localhost"), local("http://127.0.0.1:8080", "127.0.0.1"), local("http://192.168.1.20:8080", "192.168.1.20"), local("http://localhost:8080", "localhost", "shop"), local("http://shop:8080", "shop", null)]) {
      expect(containerProblem(one), one.baseUrl).toBe(NOT_A_CONTAINER);
      // Refused either way: as no container, or already as a target that cannot be disposable.
      expect(paymentProblemOn(one, config, people), one.baseUrl).toMatch(/^(The payment checks run only on a target that is a container|Only a target on this computer)/);
    }
    expect(paymentProblemOn(local("http://localhost:8080", "localhost"), config, people)).toBe(NOT_A_CONTAINER);
    // A second origin of the scope that is no container closes it too.
    expect(containerProblem({ ...target, scope: { ...target.scope, origins: [...target.scope.origins, { host: "localhost", port: 9000 }] } as WriteTarget["scope"] })).toBe(NOT_A_CONTAINER);
    expect(paymentProblemOn({ ...target, baseUrl: "https://shop.example.com", scope: { ...target.scope, origins: [{ host: "shop.example.com", port: 443 }] } as WriteTarget["scope"] }, config, people)).toContain("Only a target on this computer");
  });

  it("is refused when the stand-in is the target itself", () => {
    expect(paymentProblemOn(target, withConfig({ provider: "http://shop:8080" }), people)).toContain("the target itself");
    expect(paymentProblemOn(target, withConfig({ provider: "http://shop:9000" }), people)).toContain("the target itself");
  });

  it("is refused for a path outside the scope, and for an identity that is not there", () => {
    const narrow: WriteTarget = { ...target, scope: { ...target.scope, pathPrefixes: ["/api"] } as WriteTarget["scope"] };
    expect(paymentProblemOn(narrow, config, people)).toBe("/webhooks/provider is outside this target's path scope.");
    expect(paymentProblemOn(target, config, [{ id: BOB, enabled: true }])).toContain("identity that buys");
    expect(paymentProblemOn(target, config, [people[0] as KnownIdentity, { id: BOB, enabled: false }])).toContain("second identity");
    expect(paymentProblemOn(target, withConfig({ other: undefined }), [people[0] as KnownIdentity])).toBeNull();
  });

  it("needs a containment that was verified a short while ago, with the stand-in in the group", () => {
    const ask = (known: Containment | null, name: string | null = "shop") => paymentContainmentProblem(config, name, known, at);
    expect(ask(contained())).toBeNull();
    expect(ask(null)).toBe("containment is not checked");
    expect(ask(contained(), null)).toContain("no container is named");
    expect(ask(contained({ container: "other" }))).toBe("containment is not checked");
    expect(ask(contained({ ok: false }))).toBe("containment is not verified");
    expect(ask(contained({ fingerprint: null }))).toBe("containment is not verified");
    expect(ask(contained({ at: new Date(at.getTime() - 31 * 60_000).toISOString() }))).toContain("older than 30 minutes");
    // Verified, but the stand-in is not on a network of the target: what the target calls a provider could be anything.
    expect(ask(contained({ group: ["shop"] }))).toContain("the stand-in provider provider is not a container on a network of the target");
    expect(ask(contained({ group: ["shop", "provider-2"] }))).toContain("not a container on a network of the target");
    expect(paymentContainmentProblem({ provider: "http://shop:8080" }, "shop", contained(), at)).toBe("the stand-in provider is the target itself");
  });

  it("takes the stand-in by a name that Docker Compose gave it, where the check of the containment saw that name", () => {
    // The containers are called shop-app-1 and shop-provider-1, and answer to the names of their services.
    const compose = contained({ container: "shop-app-1", group: ["shop-app-1", "shop-provider-1"], names: { "shop-app-1": "shop-app-1", app: "shop-app-1", "shop-provider-1": "shop-provider-1", provider: "shop-provider-1" } });
    const ask = (provider: string, known: Containment = compose) => paymentContainmentProblem({ provider }, "shop-app-1", known, at);
    expect(ask("http://provider:8080")).toBeNull();
    expect(ask("http://shop-provider-1:8080")).toBeNull();
    expect(ask("http://PROVIDER:8080")).toBeNull();
    // A name of the target itself, a name nobody in the group has, and a name that leads to a container outside the group.
    expect(ask("http://app:8080")).toBe("the stand-in provider is the target itself");
    expect(ask("http://gateway:8080")).toContain("not a container on a network of the target");
    expect(ask("http://provider:8080", { ...compose, names: { ...compose.names, provider: "somewhere-else" } })).toContain("not a container on a network of the target");
    // A check from before the names were kept knows the names of the containers only.
    expect(ask("http://provider:8080", { ...compose, names: undefined })).toContain("not a container on a network of the target");
    expect(ask("http://shop-provider-1:8080", { ...compose, names: undefined })).toBeNull();
  });

  it("is asked of Docker again by the worker: the stand-in has to be on a network of the target, and not be the target", () => {
    const route = { ip: "172.30.0.2", names: { shop: "172.30.0.2", provider: "172.30.0.3" } };
    expect(standInProblem(config, route)).toBeNull();
    expect(standInProblem(config, null)).toBe("The target is not a container that was checked.");
    expect(standInProblem(config, { ...route, names: { shop: "172.30.0.2" } })).toBe("The stand-in provider provider is not on a network of the target.");
    expect(standInProblem(config, { ...route, names: { shop: "172.30.0.2", provider: "172.30.0.2" } })).toBe("The stand-in provider is the target itself.");
  });
});

describe("the worker's last look before the payment checks", () => {
  const snapshot: TargetSnapshot = { baseUrl: target.baseUrl, scope: target.scope, disposable: { confirmedAt: confirmedAt.toISOString() }, containerName: "shop" };
  const approval = { at: at.toISOString(), endsAt: new Date(at.getTime() + 30 * 60_000).toISOString(), by: "u", container: "shop", plan: "p", fingerprint: "f".repeat(64) };
  const queued = (over: Partial<ScanConfig> = {}, snap: TargetSnapshot = snapshot) => ({ snapshot: snap, config: { paymentFlow: config, approval, ...over } as ScanConfig });
  const route = { ip: "172.30.0.2", names: { shop: "172.30.0.2", provider: "172.30.0.3" } };
  const now = (over: object = {}) => ({ target, confirmed: config, identities: people, route, ...over });

  it("says yes when nothing changed", () => {
    expect(paymentRefusal(queued(), now())).toBeNull();
  });
  it("says no without a yes for this scan", () => {
    expect(paymentRefusal(queued({ approval: undefined }), now())).toBe("Nobody approved the payment checks for this scan.");
  });
  it("says no when the target is not disposable, was not when the scan was queued, or is gone", () => {
    expect(paymentRefusal(queued({}, { ...snapshot, disposable: undefined }), now())).toContain("not marked as disposable when the scan was queued");
    expect(paymentRefusal(queued(), now({ target: { ...target, disposableConfirmedAt: null } }))).toContain(NOT_DISPOSABLE);
    expect(paymentRefusal(queued(), now({ target: { ...target, disposableConfirmedAt: new Date(confirmedAt.getTime() + 1000) } }))).toContain("disposable setting was changed");
    expect(paymentRefusal(queued(), now({ target: null }))).toBe("The target has been removed.");
  });
  it("says no when the target, its container or its settings changed after the scan was queued", () => {
    expect(paymentRefusal(queued(), now({ target: { ...target, containerName: "shop-2" } }))).toContain("container of the target was changed");
    expect(paymentRefusal(queued(), now({ target: { ...target, baseUrl: "http://shop:9090" } }))).toContain("address or the scope");
    expect(paymentRefusal(queued(), now({ confirmed: null }))).toContain("changed or removed after the scan was queued");
    expect(paymentRefusal(queued(), now({ confirmed: withConfig({ card: "5555555555554444" }) }))).toContain("changed or removed after the scan was queued");
    expect(paymentRefusal(queued(), now({ confirmed: withConfig({ provider: "http://provider-2:8080" }) }))).toContain("changed or removed after the scan was queued");
    expect(paymentRefusal(queued({ paymentFlow: undefined }), now())).toBe("No payment check was confirmed when the scan was queued.");
  });
  it("says no when the settings in the scan are not ones that may run, whatever was stored", () => {
    const real = withConfig({ card: "4111111111111111" });
    expect(paymentRefusal(queued({ paymentFlow: real }), now({ confirmed: real }))).toContain("Only the published test card numbers are taken");
    const outside = withConfig({ provider: "http://api.stripe.com" });
    expect(paymentRefusal(queued({ paymentFlow: outside }), now({ confirmed: outside }))).toContain("named as a container beside the target");
  });
  it("says no when the stand-in is no longer on a network of the target, or the target is reached another way", () => {
    expect(paymentRefusal(queued(), now({ route: null }))).toBe("The target is not a container that was checked.");
    expect(paymentRefusal(queued(), now({ route: { ip: "172.30.0.2", names: { shop: "172.30.0.2" } } }))).toContain("not on a network of the target");
    expect(paymentRefusal(queued(), now({ identities: [people[0]] }))).toContain("second identity");
  });
});

describe("the secrets of the stand-in", () => {
  const key = randomBytes(32).toString("base64");
  const secrets = { webhookSecret: "secret-for-messages-0001", controlToken: "control-token-qaphela-01" };
  const bound = { targetId: TARGET_ID, provider: config.provider };

  it("are encrypted, each by itself, and come back only for the same target and the same stand-in", () => {
    const sealed = sealPaymentSecrets(secrets, bound, key);
    for (const one of Object.values(sealed)) expect(one).toMatch(/^v1:[A-Za-z0-9+/=]+$/);
    expect(JSON.stringify(sealed)).not.toContain(secrets.webhookSecret);
    expect(JSON.stringify(sealed)).not.toContain(secrets.controlToken);
    expect(openPaymentSecrets(sealed, bound, key)).toEqual(secrets);
    // The same secret, saved twice, is not the same text: nobody can see that it stayed the same.
    expect(sealPaymentSecrets(secrets, bound, key).webhookSecret).not.toBe(sealed.webhookSecret);
  });
  it("do not open for another target, another stand-in, another key, or swapped with each other", () => {
    const sealed = sealPaymentSecrets(secrets, bound, key);
    expect(() => openPaymentSecrets(sealed, { ...bound, targetId: ALICE }, key)).toThrow(VaultError);
    expect(() => openPaymentSecrets(sealed, { ...bound, provider: "http://provider-2:8080" }, key)).toThrow(VaultError);
    expect(() => openPaymentSecrets(sealed, { ...bound, provider: "http://provider:8081" }, key)).toThrow(VaultError);
    expect(() => openPaymentSecrets(sealed, bound, randomBytes(32).toString("base64"))).toThrow(VaultError);
    expect(() => openPaymentSecrets({ webhookSecret: sealed.controlToken, controlToken: sealed.webhookSecret }, bound, key)).toThrow(VaultError);
    expect(paymentContext(TARGET_ID, config.provider, "webhookSecret")).not.toBe(paymentContext(TARGET_ID, config.provider, "controlToken"));
  });
  it("are not saved without a key for the vault", () => {
    expect(() => sealPaymentSecrets(secrets, bound, "")).toThrow(VaultError);
  });
  it("have to be as long as the stand-in asks, two different values, and no card number", () => {
    expect(secretsProblem(secrets)).toBeNull();
    expect(secretsProblem({ ...secrets, webhookSecret: "short" })).toEqual({ webhookSecret: expect.stringContaining(`at least ${SECRET_MIN} characters`) as string });
    expect(secretsProblem({ webhookSecret: "", controlToken: "" })).toEqual({ webhookSecret: expect.any(String) as string, controlToken: expect.any(String) as string });
    expect(secretsProblem({ ...secrets, controlToken: secrets.webhookSecret })).toEqual({ controlToken: expect.stringContaining("another value") as string });
    expect(secretProblem("4111111111111111", "The secret")).toContain("could be a card number");
    expect(secretProblem(`${"a".repeat(20)}\nb`, "The secret")).toContain("one line");
    // What is wrong with a secret is said without the secret.
    const said = JSON.stringify(secretsProblem({ webhookSecret: "tooshort-secret", controlToken: "tooshort-token" }));
    expect(said).not.toContain("tooshort");
  });
  it("are in nothing a scan is queued with, a person is shown, or a yes is bound to", () => {
    const plan: ChangePlan = { baseUrl: target.baseUrl, scope: target.scope, containerName: "shop", recipes: [], recovery: null, templates: [], payment: { settings: config, savedAt: at.toISOString() } };
    const shown = JSON.stringify([plan, paymentWords(config), paymentInputOf(config), { paymentFlow: config } satisfies ScanConfig]);
    for (const secret of Object.values(secrets)) expect(shown).not.toContain(secret);
    expect(Object.keys(config).filter((name) => /secret|token|key/i.test(name))).toEqual([]);
    // Of the card a person is shown the last four digits, as the stand-in keeps it.
    expect(paymentWords(config).what).toContain("ends in 4242");
    expect(JSON.stringify(paymentWords(config))).not.toContain(config.card);
  });
});

describe("a person's yes to a scan with payment checks", () => {
  const plan: ChangePlan = { baseUrl: target.baseUrl, scope: target.scope, containerName: "shop", recipes: [], recovery: null, templates: [], payment: { settings: config, savedAt: at.toISOString() } };
  const yes = (of: ChangePlan = plan, containment: Containment = contained()) => ({ plan: planDigest(of), fingerprint: containment.fingerprint ?? "", noRealData: true, approved: true });
  const given = (over: Partial<Parameters<typeof approve>[1]> = {}) => ({ at, by: "user-1", plan, containment: contained(), ...over });

  it("counts for the settings that were shown, on a containment that was verified, for 30 minutes", () => {
    const approved = approve(yes(), given());
    expect(approved).toMatchObject({ ok: true, value: { container: "shop", plan: planDigest(plan), fingerprint: "f".repeat(64), endsAt: new Date(at.getTime() + 30 * 60_000).toISOString() } });
    if (!approved.ok) throw new Error("not approved");
    expect(approvalProblem(approved.value, { at: new Date(at.getTime() + 29 * 60_000), plan })).toBeNull();
    expect(approvalProblem(approved.value, { at: new Date(at.getTime() + 31 * 60_000), plan })).toContain("The approval ended");
    expect(approvalProblem(undefined, { at, plan })).toBe("Nobody approved changes for this scan.");
  });

  it("does not count where the containment is not verified", () => {
    expect(approve(yes(), given({ containment: null }))).toEqual({ ok: false, error: expect.stringContaining("containment is not checked") as string });
    expect(approve(yes(), given({ containment: contained({ ok: false }) }))).toEqual({ ok: false, error: expect.stringContaining("containment is not verified") as string });
    expect(approve(yes(), given({ plan: { ...plan, containerName: null } }))).toEqual({ ok: false, error: expect.stringContaining("no container is named") as string });
    expect(approve({ ...yes(), approved: false }, given())).toEqual({ ok: false, error: expect.stringContaining("both boxes") as string });
  });

  it("still counts for the other tests where the stand-in is not in the group, and the payment checks are then refused by themselves", () => {
    // One yes is for everything a scan would change. A stand-in that is not there must not hold back the write tests.
    const alone = contained({ group: ["shop"] });
    expect(approve(yes(plan, alone), given({ containment: alone }))).toMatchObject({ ok: true });
    // What keeps the payment checks from running there is asked apart, when the scan is offered and again by the worker.
    expect(paymentContainmentProblem(config, "shop", alone, at)).toContain("not a container on a network of the target");
    expect(standInProblem(config, { ip: "172.30.0.2", names: { shop: "172.30.0.2" } })).toContain("not on a network of the target");
  });

  it("ends when the settings, the secrets or the containment change after it was given", () => {
    const approved = approve(yes(), given());
    if (!approved.ok) throw new Error("not approved");
    const changes: [string, ChangePlan][] = [
      ["another card", { ...plan, payment: { ...plan.payment!, settings: withConfig({ card: "5555555555554444" }) } }],
      ["another stand-in", { ...plan, payment: { ...plan.payment!, settings: withConfig({ provider: "http://provider-2:8080" }) } }],
      ["another path", { ...plan, payment: { ...plan.payment!, settings: withConfig({ webhook: "/hooks/provider" }) } }],
      ["a check more", { ...plan, payment: { ...plan.payment!, settings: withConfig({ other: undefined }) } }],
      // The settings are the same, and the secrets were saved again.
      ["the secrets", { ...plan, payment: { ...plan.payment!, savedAt: new Date(at.getTime() + 1000).toISOString() } }],
      ["removed", { ...plan, payment: null }],
    ];
    for (const [what, changed] of changes) {
      expect(planDigest(changed), what).not.toBe(planDigest(plan));
      expect(approvalProblem(approved.value, { at, plan: changed }), what).toContain("changed after the scan was approved");
      // And a yes that was shown the old settings is not taken for the new ones.
      expect(approve(yes(), given({ plan: changed })), what).toEqual({ ok: false, error: expect.stringContaining("changed after this was shown") as string });
    }
    expect(approve(yes(), given({ containment: contained({ fingerprint: "e".repeat(64) }) }))).toEqual({ ok: false, error: expect.stringContaining("changed after this was shown") as string });
    expect(approvalProblem(approved.value, { at, plan: null })).toBe("The target has been removed.");
  });

  it("is bound to the same digest as before for a target without payment checks", () => {
    const { payment: _payment, ...before } = plan;
    void _payment;
    expect(planDigest({ ...plan, payment: null })).toBe(planDigest(before));
    expect(planDigest({ ...plan, payment: undefined })).toBe(planDigest(before));
  });

  it("is asked for in words that say what runs, and that no real money moves", () => {
    const words = paymentWords(config);
    expect(words.name).toBe("Payment checks");
    for (const text of ["http://provider:8080", "No real card is used and no real money moves", "an honest payment with a test card, first", "the same one twice", "the return page", "one voucher in a handful of requests at once", "one refund in a handful of requests at once", "as the second identity"]) expect(words.what, text).toContain(text);
    expect(words.leaves).toContain("Qaphela does not remove them");
    const small = paymentWords(withConfig({ other: undefined, returnPath: undefined, voucher: undefined, refundPath: undefined }));
    for (const text of ["the return page", "voucher", "refund", "second identity"]) expect(small.what, text).not.toContain(text);
  });
});

describe("the plan of a scan", () => {
  const tools = (over: Parameters<typeof planFor>[1]) => planFor("standard", over).map((step) => step.tool);
  it("has the payment checks only where a person confirmed their settings", () => {
    expect(tools({})).not.toContain("payment-flow");
    expect(tools({ paymentFlow: config })).toContain("payment-flow");
    expect(planFor("recon", { paymentFlow: config }).map((step) => step.tool)).toContain("payment-flow");
  });
  it("runs them once, after everything that only reads and before the sessions are tested", () => {
    const plan = tools({ identities: [{ id: ALICE, label: "alice", role: "user" }], paymentFlow: config });
    expect(plan.filter((tool) => tool === "payment-flow")).toHaveLength(1);
    expect(plan.indexOf("payment-flow")).toBeGreaterThan(plan.indexOf("payment-pages"));
    expect(plan.indexOf("payment-flow")).toBeGreaterThan(plan.indexOf("access"));
    expect(plan.indexOf("payment-flow")).toBeLessThan(plan.indexOf("session"));
  });
  it("leaves them out of a retest of another step", () => {
    expect(tools({ paymentFlow: config, retest: { findingId: "f", steps: ["headers"] } })).not.toContain("payment-flow");
  });
});
