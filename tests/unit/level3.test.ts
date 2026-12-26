import { describe, expect, it } from "vitest";
import type { ScanConfig, TargetSnapshot } from "@/db/schema";
import { approve, approvalProblem, type ChangePlan, outsideRefusal, planDigest } from "@/lib/containment/approval";
import type { Containment } from "@/lib/containment/rules";
import { type TargetInput, validateTarget } from "@/lib/targets/validate";
import { type KnownIdentity, paymentProblemOn, paymentRefusal, placeProblem } from "@/lib/writes/payment-permission";
import { disposableProblem, isOutside, NOT_LOCAL, targetProblem, writePermission, type WriteTarget } from "@/lib/writes/permission";
import { WriteLedger, WriteRefused } from "@/scanner-images/egress-proxy/ledger";
import { type PaymentFlowConfig, paymentProblem } from "@/scanner-images/egress-proxy/payment-rules";
import type { WriteRecipe } from "@/scanner-images/egress-proxy/recipes";

/**
 * Level 3 (ROADMAP 6C): the write tests and the payment checks on a system that a person declared a test
 * system outside Docker. Every gate is asked with and without the declaration, so that nothing opens by it
 * that it does not name.
 */

const ALICE = "11111111-1111-4111-8111-111111111111";
const recipe: WriteRecipe = {
  id: "r1",
  name: "Notes",
  create: { method: "POST", path: "/notes", type: "json", fields: { title: "x", done: false } },
  idFrom: { place: "json", field: "id" },
  markerField: "title",
  read: { path: "/notes/{id}", field: "title" },
  update: { method: "PATCH", path: "/notes/{id}", type: "json", fields: { title: "x" } },
  remove: { method: "DELETE", path: "/notes/{id}" },
};
const payment = (provider: string): PaymentFlowConfig => ({
  provider,
  card: "4242424242424242",
  owner: ALICE,
  currency: "ZAR",
  order: { path: "/api/orders", type: "json", fields: { sku: "basic" }, idField: "id" },
  amountField: "amount",
  currencyField: "currency",
  pay: { path: "/api/orders/{order}/pay", urlField: "pay_url" },
  read: { path: "/api/orders/{order}", statusField: "status", paid: "paid" },
  webhook: "/webhooks/provider",
});
const people: KnownIdentity[] = [{ id: ALICE, enabled: true }];

const confirmedAt = new Date("2026-12-25T08:00:00.000Z");
const declaredAt = new Date("2026-12-25T08:05:00.000Z");
const at = new Date("2026-12-25T09:00:00.000Z");
const scopeOf = (host: string, port: number) => ({ origins: [{ host, port }], pathPrefixes: ["/"] }) as WriteTarget["scope"];
const uat: WriteTarget = { baseUrl: "https://uat.shop.example", scope: scopeOf("uat.shop.example", 443), disposableConfirmedAt: confirmedAt, uncontainedAt: declaredAt };
const undeclared: WriteTarget = { ...uat, uncontainedAt: null };
const container: WriteTarget = { baseUrl: "http://shop:8080", scope: scopeOf("shop", 8080), disposableConfirmedAt: confirmedAt, containerName: "shop", uncontainedAt: declaredAt };

const plan = (over: Partial<ChangePlan> = {}): ChangePlan => ({ baseUrl: uat.baseUrl, scope: uat.scope, containerName: null, recipes: [recipe], recovery: null, templates: [], uncontained: declaredAt.toISOString(), ...over });
const yes = (of: ChangePlan, over: object = {}) => ({ plan: planDigest(of), fingerprint: planDigest(of), noRealData: true, approved: true, uncontained: true, ...over });

describe("level 3: a declared test system outside Docker", () => {
  it("may be disposable although it is not on this computer, and only with the declaration", () => {
    expect(disposableProblem(uat)).toBeNull();
    expect(disposableProblem(undeclared)).toBe(NOT_LOCAL);
    expect(disposableProblem({ ...uat, disposableConfirmedAt: null })).not.toBeNull();
  });

  it("is outside only where it is no container: a container keeps every rule of a container", () => {
    expect(isOutside(uat)).toBe(true);
    expect(isOutside(undeclared)).toBe(false);
    expect(isOutside(container)).toBe(false);
    expect(isOutside({ ...uat, baseUrl: "http://localhost:3000", scope: scopeOf("localhost", 3000) })).toBe(true);
  });

  it("the form takes the disposable box for the declared address, as the server knows it, and for no other", () => {
    const input: TargetInput = { name: "UAT", baseUrl: "https://uat.shop.example", pathPrefixes: "", profile: "standard", notes: "", disposable: true, disposableFor: "https://uat.shop.example" };
    expect(validateTarget(input)).toMatchObject({ ok: false, fieldErrors: { disposable: NOT_LOCAL } });
    expect(validateTarget(input, "https://uat.shop.example/")).toMatchObject({ ok: true, value: { disposable: true } });
    expect(validateTarget(input, "https://other.example")).toMatchObject({ ok: false, fieldErrors: { disposable: NOT_LOCAL } });
  });
});

describe("level 3: the yes for one scan", () => {
  it("is given without a container only where the target is declared and the dialog said so", () => {
    const of = plan();
    const given = approve(yes(of), { at, by: "u", plan: of, containment: null });
    expect(given).toMatchObject({ ok: true, value: { uncontained: true, container: "", fingerprint: "", plan: planDigest(of) } });
    // Not declared: the old answer.
    const bare = plan({ uncontained: null });
    expect(approve(yes(bare), { at, by: "u", plan: bare, containment: null })).toMatchObject({ ok: false, error: expect.stringContaining("no container is named") as string });
    // Declared, but the dialog was the one of a container.
    expect(approve(yes(of, { uncontained: undefined }), { at, by: "u", plan: of, containment: null }).ok).toBe(false);
  });

  it("needs both boxes and the plan that was shown", () => {
    const of = plan();
    expect(approve(yes(of, { noRealData: false }), { at, by: "u", plan: of, containment: null })).toMatchObject({ ok: false, error: expect.stringContaining("both boxes") as string });
    expect(approve(yes(of, { approved: false }), { at, by: "u", plan: of, containment: null }).ok).toBe(false);
    expect(approve(yes(of), { at, by: "u", plan: plan({ recipes: [{ ...recipe, name: "Other" }] }), containment: null })).toMatchObject({ ok: false, error: expect.stringContaining("changed after this was shown") as string });
  });

  it("covers nothing but write tests and payment checks", () => {
    const only = plan({ recipes: [], recovery: {} as ChangePlan["recovery"] });
    expect(approve(yes(only), { at, by: "u", plan: only, containment: null })).toMatchObject({ ok: false, error: expect.stringContaining("only write tests and payment checks") as string });
    expect(outsideRefusal({ uncontained: true })).toContain("only in a container");
    expect(outsideRefusal({})).toBeNull();
    expect(outsideRefusal(undefined)).toBeNull();
  });

  it("is another question when the declaration is taken back or made again", () => {
    const of = plan();
    expect(planDigest(of)).not.toBe(planDigest(plan({ uncontained: null })));
    expect(planDigest(of)).not.toBe(planDigest(plan({ uncontained: "2026-12-25T10:00:00.000Z" })));
    // A plan without it gives the digest it gave before level 3.
    expect(planDigest(plan({ uncontained: null }))).toBe(planDigest({ baseUrl: uat.baseUrl, scope: uat.scope, containerName: null, recipes: [recipe], recovery: null, templates: [] }));
    const given = approve(yes(of), { at, by: "u", plan: of, containment: null });
    expect(given.ok && approvalProblem(given.value, { at, plan: plan({ uncontained: null }) })).toContain("changed after the scan was approved");
    expect(given.ok && approvalProblem(given.value, { at, plan: of })).toBeNull();
  });

  it("a container that was checked is never approved as if it were none", () => {
    const contained: Containment = { ok: true, at: at.toISOString(), container: "shop", group: ["shop"], checks: [], fingerprint: "f".repeat(64) };
    const of = plan({ baseUrl: "http://shop:8080", scope: scopeOf("shop", 8080), containerName: "shop" });
    expect(approve(yes(of), { at, by: "u", plan: of, containment: contained })).toMatchObject({ ok: false, error: expect.stringContaining("container that was checked") as string });
    expect(approve({ ...yes(of), uncontained: undefined, fingerprint: "f".repeat(64) }, { at, by: "u", plan: of, containment: contained })).toMatchObject({ ok: true, value: { container: "shop" } });
  });
});

describe("level 3: what the worker asks again", () => {
  const snapshot: TargetSnapshot = { baseUrl: uat.baseUrl, scope: uat.scope, disposable: { confirmedAt: confirmedAt.toISOString() }, uncontained: { at: declaredAt.toISOString() } };
  const config: ScanConfig = { writeRecipes: [recipe] };

  it("lets the write tests through and tells the proxy that the target is outside", () => {
    expect(writePermission({ snapshot, config }, { target: uat, confirmed: [recipe] })).toMatchObject({ ok: true, writes: { outside: true, origin: "https://uat.shop.example" } });
  });

  it("closes them when the declaration was taken back or made again after the scan was queued", () => {
    expect(targetProblem(snapshot, undeclared)).not.toBeNull();
    expect(targetProblem(snapshot, { ...uat, uncontainedAt: new Date("2026-12-25T08:30:00.000Z") })).toContain("declaration");
    expect(targetProblem({ ...snapshot, uncontained: undefined }, uat)).not.toBeNull();
    expect(targetProblem(snapshot, uat)).toBeNull();
  });

  it("a local target that is not declared is not told to be outside", () => {
    const local: WriteTarget = { baseUrl: "http://localhost:3000", scope: scopeOf("localhost", 3000), disposableConfirmedAt: confirmedAt };
    const permission = writePermission({ snapshot: { baseUrl: local.baseUrl, scope: local.scope, disposable: { confirmedAt: confirmedAt.toISOString() } }, config }, { target: local, confirmed: [recipe] });
    expect(permission.ok && "outside" in permission.writes).toBe(false);
  });
});

describe("level 3: the proxy's own check of the write tests", () => {
  const allow = [{ host: "uat.shop.example", port: 443 }];
  it("refuses a target that is not on this computer, unless the worker says it is a declared test system", () => {
    expect(() => new WriteLedger({ recipes: [recipe], maxWrites: 10 }, allow, "https://uat.shop.example")).toThrow(WriteRefused);
    expect(() => new WriteLedger({ recipes: [recipe], maxWrites: 10, outside: true }, allow, "https://uat.shop.example")).not.toThrow();
  });
  it("and then still only writes to the registered address", () => {
    expect(() => new WriteLedger({ recipes: [recipe], maxWrites: 10, outside: true }, allow, "https://elsewhere.example")).toThrow(/not in the scope/);
    expect(() => new WriteLedger({ recipes: [recipe], maxWrites: 10, outside: true }, [], "https://uat.shop.example")).toThrow(WriteRefused);
  });
});

describe("level 3: the payment checks", () => {
  it("take a stand-in on this computer or a private address, and never a name with a dot or a public address", () => {
    for (const provider of ["http://localhost:4390", "http://127.0.0.1:4390", "http://192.168.1.20:8080", "http://10.0.0.5:8080"]) expect(paymentProblem(payment(provider), { outside: true }), provider).toBeNull();
    for (const provider of ["http://sandbox.provider.example", "http://8.8.8.8:8080", "http://provider:8080", "https://localhost:4390", "http://localhost.example.com"]) expect(paymentProblem(payment(provider), { outside: true }), provider).not.toBeNull();
  });

  it("in a container nothing changed: the stand-in is the name of a container, and this computer is refused", () => {
    expect(paymentProblem(payment("http://provider:8080"))).toBeNull();
    expect(paymentProblem(payment("http://localhost:4390"))).toContain("container beside the target");
  });

  it("may be set up on a declared test system, and not on the same system without the declaration", () => {
    expect(placeProblem(uat)).toBeNull();
    expect(paymentProblemOn(uat, payment("http://localhost:4390"), people)).toBeNull();
    expect(paymentProblemOn(undeclared, payment("http://localhost:4390"), people)).not.toBeNull();
    expect(paymentProblemOn(uat, payment("http://localhost:4390"), [])).toContain("identity that buys");
    // The stand-in may not be the target.
    expect(paymentProblemOn({ ...uat, baseUrl: "http://localhost:4390", scope: scopeOf("localhost", 4390) }, payment("http://localhost:4390"), people)).toContain("target itself");
  });

  it("a container that is declared too keeps the rules of a container", () => {
    expect(paymentProblemOn(container, payment("http://localhost:4390"), people)).toContain("container beside the target");
    expect(paymentProblemOn(container, payment("http://provider:8080"), people)).toBeNull();
  });

  it("the worker runs them without asking Docker where the stand-in is, and only with a yes", () => {
    const settings = payment("http://localhost:4390");
    const snapshot: TargetSnapshot = { baseUrl: uat.baseUrl, scope: uat.scope, disposable: { confirmedAt: confirmedAt.toISOString() }, uncontained: { at: declaredAt.toISOString() } };
    const approval = { at: at.toISOString(), endsAt: at.toISOString(), by: "u", container: "", plan: "p", fingerprint: "", uncontained: true as const };
    const now = { target: uat, confirmed: settings, identities: people, route: null };
    expect(paymentRefusal({ snapshot, config: { paymentFlow: settings, approval } }, now)).toBeNull();
    expect(paymentRefusal({ snapshot, config: { paymentFlow: settings } }, now)).toContain("Nobody approved");
    expect(paymentRefusal({ snapshot, config: { paymentFlow: settings, approval } }, { ...now, target: undeclared })).not.toBeNull();
  });
});
