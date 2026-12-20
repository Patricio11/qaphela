import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type GuardedRoute, handlerChecks, isAuthMiddleware, LARAVEL_GAP_RULE, laravelGapDrafts, laravelGaps } from "@/lib/engine/laravel-gap";
import { type Reported, sameWeakness } from "@/lib/engine/same-weakness";
import { readSource } from "@/lib/scan/source-routes";
import { PLANTED_LARAVEL_GAPS, writePackRepo } from "../fixtures/pack-repo.mjs";

/**
 * A Laravel route that no middleware checks the caller for (lib/engine/laravel-gap.ts). The comparison
 * is pure, so most of this hands it routes. The last part reads the planted Laravel folder the way a
 * scan does and wants exactly the planted answers.
 */

const WRITES = "{\n        Order::destroy($id);\n        return back();\n    }\n";
const handler = (code = WRITES, requests: string[] = []): GuardedRoute["handler"] => ({ name: "App\\Http\\Controllers\\OrderController@destroy", file: "app/Http/Controllers/OrderController.php", line: 9, snippet: "    public function destroy($id)", code, requests });
const route = (template: string, methods: string[], middleware: string[], over: Partial<GuardedRoute> = {}): GuardedRoute => ({ template, methods, file: "routes/web.php", middleware, handler: handler(), ...over });

describe("a Laravel route that no middleware checks the caller for", () => {
  const list = route("/orders", ["GET"], ["web", "auth"]);
  const remove = route("/orders/{order}", ["DELETE"], ["web"]);

  it("is reported when it changes something and nothing in its handler checks the caller", () => {
    const got = laravelGaps([list, remove]);
    expect(got).toMatchObject({ state: "compared", covered: 1, left: 1, unread: [] });
    expect(got.gaps).toEqual([{ route: remove, why: "changes", methods: ["DELETE"], beside: "/orders", used: ["auth"] }]);
  });

  it("is not reported when its handler, the constructor or a form request asks who the caller is", () => {
    for (const code of ["{ $this->authorize('delete', $order); }", "{ if (Gate::denies('delete')) abort(403); }", "{ $user = Auth::user(); }", "{ auth()->user()->orders()->delete(); }", "{ $request->user()->orders()->delete(); }", "{ if ($user->cannot('delete', $order)) abort(403); }"]) {
      expect(laravelGaps([list, route("/orders/{order}", ["DELETE"], ["web"], { handler: handler(code) })]).gaps, code).toEqual([]);
    }
    expect(laravelGaps([list, route("/orders/{order}", ["DELETE"], ["web"], { handler: handler(WRITES, ["{\n        return $this->user()->can('delete');\n    }"]) })]).gaps).toEqual([]);
  });

  it("is reported when its form request says yes to everyone", () => {
    const open = handler(WRITES, ["{\n        return true;\n    }"]);
    expect(open && handlerChecks(open)).toBe(false);
    expect(laravelGaps([list, route("/orders/{order}", ["DELETE"], ["web"], { handler: open })]).gaps).toHaveLength(1);
  });

  it("is not reported when it must be open, is for guests, or proves a message of another system", () => {
    for (const template of ["/login", "/register", "/api/webhooks/stripe", "/payments/callback", "/sanctum/token", "/forgot-password"]) expect(laravelGaps([list, route(template, ["POST"], ["web"])]).gaps, template).toEqual([]);
    expect(laravelGaps([list, route("/enter", ["POST"], ["web", "guest"])]).gaps).toEqual([]);
    expect(laravelGaps([list, route("/hooks/pay", ["POST"], ["api"], { handler: handler("{ if (!hash_equals($expected, $given)) abort(400); Order::create([]); }") })]).gaps).toEqual([]);
  });

  it("is reported, less surely, when it only reads and lies beside routes that carry the middleware", () => {
    const pdf = route("/orders/{order}/pdf", ["GET"], ["web"]);
    const got = laravelGaps([list, pdf, route("/about", ["GET"], ["web"])]);
    expect(got.gaps).toEqual([{ route: pdf, why: "beside", methods: [], beside: "/orders", used: ["auth"] }]);
    expect(laravelGapDrafts(got.gaps)[0]).toMatchObject({ confidence: "low", severity: "medium" });
  });

  it("says nothing of a route whose handler is not in the source, and counts it", () => {
    expect(laravelGaps([list, route("/orders/{order}", ["DELETE"], ["web"], { handler: null })])).toMatchObject({ gaps: [], unread: ["/orders/{order}"] });
  });

  it("compares nothing where no route carries middleware that checks the caller", () => {
    expect(laravelGaps([])).toMatchObject({ state: "none" });
    expect(laravelGaps([route("/orders/{order}", ["DELETE"], ["web", "throttle"])])).toMatchObject({ state: "no-check", gaps: [], left: 1 });
  });

  it("one address that one file answers is one finding, with every method that changes something", () => {
    const got = laravelGaps([list, route("/orders/{order}", ["PUT", "PATCH"], ["web"]), remove]);
    expect(got.gaps).toHaveLength(1);
    expect(got.gaps[0]?.methods).toEqual(["PUT", "PATCH", "DELETE"]);
  });

  it("knows middleware that checks the caller by its short name, with what follows the colon, and by its class", () => {
    for (const name of ["auth", "auth:sanctum", "auth.basic", "verified", "can:update,post", "role:admin", "permission:edit", "password.confirm", "signed", "App\\Http\\Middleware\\Authenticate", "Illuminate\\Auth\\Middleware\\Authorize", "App\\Http\\Middleware\\EnsureUserIsAdmin", "Laravel\\Sanctum\\Http\\Middleware\\CheckAbilities"]) expect(isAuthMiddleware(name), name).toBe(true);
    for (const name of ["web", "api", "throttle:60,1", "guest", "bindings", "App\\Http\\Middleware\\TrimStrings", "Illuminate\\Session\\Middleware\\StartSession", "App\\Http\\Middleware\\SetLocale"]) expect(isAuthMiddleware(name), name).toBe(false);
  });
});

describe("on the planted Laravel source, read the way a scan reads it", () => {
  let root = "";
  let guarded: GuardedRoute[] = [];
  beforeAll(async () => {
    root = writePackRepo(mkdtempSync(path.join(tmpdir(), "qaphela-lgap-")), "laravel");
    guarded = (await readSource(root)).guarded ?? [];
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it("each route is read with the middleware of its group and of its controller, and where its handler is written", () => {
    const by = new Map(guarded.map((one) => [`${one.methods.join(",")} ${one.template}`, one]));
    expect(by.get("GET /invoices")?.middleware).toEqual(expect.arrayContaining(["web", "auth", "verified"]));
    expect(by.get("DELETE /invoices/{invoice}")?.middleware).toEqual(["web"]);
    expect(by.get("POST /reports")?.middleware).toEqual(expect.arrayContaining(["auth"]));
    expect(by.get("DELETE /invoices/{invoice}")?.handler).toMatchObject({ name: "App\\Http\\Controllers\\InvoiceController@destroy", file: "app/Http/Controllers/InvoiceController.php", line: 14 });
    expect(by.get("POST /notes")?.handler?.requests).toHaveLength(1);
  });

  it("exactly the planted routes are reported, each with its file, its line and how sure the rule is", () => {
    const result = laravelGaps(guarded);
    expect(result).toMatchObject({ state: "compared", unread: [] });
    const drafts = laravelGapDrafts(result.gaps);
    expect(drafts.map((one) => ({ file: one.location.value, line: one.location.kind === "file" ? one.location.line : 0, confidence: one.confidence }))).toEqual(PLANTED_LARAVEL_GAPS.map(({ file, line, confidence }) => ({ file, line, confidence })));
    expect(result.gaps.map((gap) => [gap.route.template, gap.why])).toEqual(PLANTED_LARAVEL_GAPS.map((one) => [one.route, one.why]));
    const [first] = drafts;
    expect(first).toMatchObject({ tool: "routes", ruleId: LARAVEL_GAP_RULE, category: "access_control", cwe: "CWE-862", severity: "medium", title: "No middleware checks the caller for /invoices/{invoice}: app/Http/Controllers/InvoiceController.php" });
    expect(first?.description).toContain("The routes of this application check who the caller is with middleware: auth, verified. The route /invoices/{invoice}, written in routes/web.php and answered by App\\Http\\Controllers\\InvoiceController@destroy, carries only: web. It answers DELETE, which changes something.");
    expect(first?.evidence).toMatchObject({ kind: "code", path: "app/Http/Controllers/InvoiceController.php", startLine: 14 });
    expect(JSON.stringify(first?.evidence)).toContain("public function destroy");
    for (const draft of drafts) expect(draft.verification).toBeUndefined();
    // Two routes that one file answers are two findings, each its own.
    expect(new Set(drafts.map((one) => one.fingerprint)).size).toBe(drafts.length);
  });

  it("is joined to no other finding as the same weakness", () => {
    const reported: Reported[] = [
      { id: "a", rules: [{ tool: "routes", ruleId: LARAVEL_GAP_RULE }], location: { kind: "file", value: "app/Http/Controllers/InvoiceController.php", line: 14 }, createdAt: 1, lastSeenAt: 1 },
      { id: "b", rules: [{ tool: "opengrep", ruleId: "opengrep:laravel-request-into-model" }], location: { kind: "file", value: "app/Http/Controllers/InvoiceController.php", line: 14 }, createdAt: 1, lastSeenAt: 1 },
    ];
    expect(sameWeakness(reported)).toEqual([]);
  });
});
