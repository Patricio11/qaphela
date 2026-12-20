import { describe, expect, it } from "vitest";
import { routeCoverage } from "@/lib/engine/route-coverage";
import type { SourceRoute } from "@/lib/engine/routes";
import { testedRoutes } from "@/lib/scan/run-scan";
import { testedSentences } from "@/lib/scan/source-sentences";
import type { ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";

const route = (template: string, over: Partial<SourceRoute> = {}): SourceRoute => ({ template, methods: ["GET"], file: `app${template}/route.js`, kind: "handler", ...over });
const entry = (path: string, over: Partial<ProxyLogEntry> = {}): ProxyLogEntry => ({ event: "request", at: "2026-12-20T10:00:00.000Z", kind: "http", method: "GET", host: "shop.test", port: 80, path, decision: "allow", ...over });

describe("routes in the source against routes tested", () => {
  it("counts a route as asked for when a request went to an address of it", () => {
    const found = routeCoverage([route("/products"), route("/orders/{id}"), route("/admin/export")], ["/products?category=a", "/orders/7"]);
    expect(found).toEqual({ routes: 3, asked: 2, never: [{ template: "/admin/export", refused: false }] });
  });

  it("does not take a longer or shorter address for a route", () => {
    expect(routeCoverage([route("/orders/{id}")], ["/orders", "/orders/7/lines"]).asked).toBe(0);
  });

  it("knows a route that takes any number of segments", () => {
    const some = route("/docs/{slug}", { rest: "some" });
    const any = route("/files/{path}", { rest: "any" });
    expect(routeCoverage([some, any], ["/docs/a/b", "/files"]).asked).toBe(2);
    expect(routeCoverage([some], ["/docs"]).asked).toBe(0);
  });

  it("says which of the routes without a request the scan refused to open", () => {
    const found = routeCoverage([route("/jobs/run", { changes: "writes to the database" }), route("/about")], []);
    expect(found.never).toEqual([{ template: "/about", refused: false }, { template: "/jobs/run", refused: true }]);
  });

  it("counts an address once where a page and a handler share it", () => {
    expect(routeCoverage([route("/cart", { kind: "page" }), route("/cart")], ["/cart"])).toEqual({ routes: 1, asked: 1, never: [] });
  });

  it("reads only what the proxy let through to the target", () => {
    const routes = [route("/products"), route("/item"), route("/inbox")];
    const tested = testedRoutes(routes, [entry("/products"), entry("/item", { decision: "deny", reason: "budget" }), entry("/inbox", { kind: "mailbox" })]);
    expect(tested).toEqual({ routes: 3, asked: 1, never: [{ template: "/inbox", refused: false }, { template: "/item", refused: false }] });
  });

  it("says it in a sentence", () => {
    const base = { state: "read" as const, routes: 3, changing: 0, changingRoutes: [], unread: 0, unreadFiles: [], cut: false };
    expect(testedSentences(base)).toEqual([]);
    expect(testedSentences({ ...base, tested: { routes: 3, asked: 3, never: [] } })).toEqual(["A request of this scan went to 3 of the 3 routes in the source."]);
    expect(testedSentences({ ...base, tested: { routes: 3, asked: 1, never: [{ template: "/a", refused: true }, { template: "/b", refused: false }] } })[0]).toBe(
      "A request of this scan went to 1 of the 3 routes in the source. None went to 2, of which 1 was refused because the source changes something there. A route that no request went to was not tested by anything that works on the running target.",
    );
  });
});
