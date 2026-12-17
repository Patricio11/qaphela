import { describe, expect, it } from "vitest";
import { summariseEgress, summariseSource, upstreamAnswered } from "@/lib/scan/run-scan";
import { sayPlace, sourceSentences } from "@/lib/scan/source-sentences";
import type { ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";

const entry = (over: Partial<ProxyLogEntry>): ProxyLogEntry => ({ event: "request", at: "2026-12-15T00:00:00.000Z", kind: "http", method: "GET", host: "localhost", port: 3000, decision: "allow", ...over });

describe("what a scan says about the source", () => {
  const route = (template: string, changes?: string) => ({ template, methods: ["GET"], file: `app${template}/page.tsx`, kind: "page" as const, ...(changes ? { changes } : {}) });
  type Reading = NonNullable<Parameters<typeof summariseSource>[0]>;
  const reading = (over: Partial<Reading>): Reading => {
    const routes = over.routes ?? [];
    return { routes, changes: [], places: routes.map((one) => ({ place: one.template, file: one.file, routes: [one], writes: one.changes ? [one.changes] : [], passed: [], cut: false })), allowed: [], lapsed: [], rewrites: { elsewhere: 0, unclear: 0, middleware: false }, unread: [], packages: { read: [], unread: [] }, cut: false, ...over };
  };
  const said = (over?: Partial<Reading>) => sourceSentences(summariseSource(over && reading(over))).join(" ");

  it("says without source that a harmless looking address can only be narrowed, not ruled out", () => {
    expect(summariseSource(undefined).state).toBe("none");
    expect(said()).toContain("No source code was available");
    expect(said()).toContain("It does not rule it out.");
    const empty = said({});
    expect(empty).toContain("Other frameworks are not read yet.");
    expect(empty).toContain("It does not rule it out.");
  });
  it("says with source what was read, what was not, and still promises nothing", () => {
    const text = said({ routes: [route("/a", "db.update in lib/a.ts"), route("/b")], unread: ["lib/big.ts"], cut: true });
    for (const part of ["2 routes read", "therefore refused: 1.", "1 (lib/big.ts)", "routes can be missing", "does not rule it out"]) expect(text).toContain(part);
    const packages = said({ routes: [route("/b")], packages: { read: ["a", "b"], unread: ["b"] } });
    for (const part of ["could not be followed: b.", "in 2 installed packages was followed", "go by the names"]) expect(packages).toContain(part);
    expect(sourceSentences({ ...summariseSource(reading({ routes: [route("/b")] })), packages: undefined }).join(" ")).toContain("An installed package is not read");
    expect(said({ routes: [route("/b")] })).toContain("None was seen to change something");
  });
  it("cuts the list and not the number", () => {
    const summary = summariseSource(reading({ routes: Array.from({ length: 70 }, (_, i) => route(`/r${i}`, "x")) }));
    expect([summary.changing, summary.changingRoutes.length]).toEqual([70, 50]);
    expect(sourceSentences(summary).join(" ")).toContain("The first 50 are listed.");
  });
  it("puts what routes share first, with how many it covers, and what was let through or allowed", () => {
    const routes = [route("/a", "x"), route("/b", "x")];
    const place = (over: object) => ({ place: "/a", file: "app/a/page.tsx", routes: [routes[0]!], writes: [] as string[], passed: [] as string[], cut: false, ...over });
    const summary = summariseSource(
      reading({
        routes,
        places: [place({ writes: ["db.update(a) in a.ts"], passed: ["db.insert(logs) in hidden.ts"] }), place({ place: "app/layout.tsx", file: "app/layout.tsx", routes, writes: ["db.delete(b) in b.ts"] }), place({ place: "/b", passed: ["db.insert(logs) in log.ts"], cut: true }), place({ place: "/c", writes: ["db.update(c) in c.ts"], passed: ["db.insert(logs) in log.ts"] })],
        allowed: [{ place: "/c", writes: ["db.update(c) in c.ts"], reason: "Only counts." }],
        lapsed: [{ place: "/old", writes: ["x"], reason: "Was fine." }],
        rewrites: { elsewhere: 1, unclear: 2, middleware: true },
      }),
    );
    expect(summary.changingRoutes.map((one) => [sayPlace(one), one.allowable])).toEqual([["app/layout.tsx, on 2 routes", false], ["/a", true]]);
    // What a refused route would do is not let through: it was not opened.
    expect(summary.letThrough).toEqual([{ write: "db.insert(logs) in log.ts", covers: 2, places: ["/b", "/c"] }]);
    expect(summary.allowed).toEqual([{ place: "/c", reason: "Only counts." }]);
    const text = sourceSentences(summary).join(" ");
    for (const part of ["That is every route", "/old", "not followed to the end: /b.", "Rewrites to another system, whose source is not here: 1.", "could not be understood: 2.", "The middleware sends some addresses on"]) expect(text).toContain(part);
  });
});

describe("summariseEgress", () => {
  it("counts allowed and refused requests and lists each refused host once", () => {
    expect(
      summariseEgress([
        entry({}),
        entry({ kind: "connect" }),
        entry({ decision: "deny", host: "example.com", port: 443 }),
        entry({ decision: "deny", host: "example.com", port: 443 }),
        entry({ decision: "deny", host: "cdn.example.net", port: 80 }),
      ]),
    ).toEqual({ allowed: 2, refused: 3, refusedHosts: ["cdn.example.net:80", "example.com:443"] });
  });
  it("counts a refusal for the method apart from a refusal for the address", () => {
    const method = (m: string) => entry({ decision: "deny", method: m, reason: `method not allowed on this profile: ${m}` });
    expect(summariseEgress([entry({}), method("POST"), method("POST"), method("DELETE"), entry({ decision: "deny", host: "example.com", port: 443, reason: "host and port not in scope" })])).toEqual({
      allowed: 1,
      refused: 1,
      refusedHosts: ["example.com:443"],
      refusedMethods: { POST: 2, DELETE: 1 },
    });
  });
  it("says what each refusal was for, and never lists the target as a refused address", () => {
    const deny = (reason: string, over: Partial<ProxyLogEntry> = {}) => entry({ decision: "deny", reason, ...over });
    expect(
      summariseEgress([
        entry({ certError: "SELF_SIGNED_CERT" }),
        deny("host header not in scope: neighbour.example"),
        deny("path not in scope"),
        deny("overrides the request: x-forwarded-host names another site: oast.me"),
        deny("not opened: it would end the session", { path: "/logout?token=abcdef", identity: "user A" }),
        deny("not opened: it would end the session", { path: "/logout?token=abcdef", identity: "user B" }),
        deny("the identity's session was lost"),
      ]),
    ).toEqual({ allowed: 1, refused: 0, refusedHosts: [], refusedHostHeaders: 1, refusedOverrides: 1, refusedPaths: 1, guardedPaths: ["/logout?token=****"], certError: "SELF_SIGNED_CERT" });
  });
  it("lists the target's own addresses that were not opened, and only counts a scanner's guesses", () => {
    const guarded = (path: string) => entry({ decision: "deny", reason: "not opened: it looks like it changes something", path });
    const entries = [entry({}), guarded("/orders/1/delete"), guarded("/wp-admin?do_reset=1"), guarded("/wp-admin?do_reset=1"), guarded("/orders/1/delete"), guarded("/account/close/send")];
    expect(summariseEgress(entries, [{ from: 0, probes: false }, { from: 2, probes: true }, { from: 5, probes: false }])).toMatchObject({ guardedPaths: ["/account/close/send", "/orders/1/delete"], guardedProbes: 1 });
  });
  it("is all zeroes for a scan that made no request", () => {
    expect(summariseEgress([])).toEqual({ allowed: 0, refused: 0, refusedHosts: [] });
  });
});

describe("upstreamAnswered", () => {
  it("is false when the proxy answered for a target that is down, or refused everything", () => {
    expect(upstreamAnswered([])).toBe(false);
    expect(upstreamAnswered([entry({ status: 502, reason: "upstream error: connect ECONNREFUSED" })])).toBe(false);
    expect(upstreamAnswered([entry({ decision: "deny", reason: "host and port not in scope" })])).toBe(false);
  });
  it("is true once the target itself has answered, whatever the status", () => {
    expect(upstreamAnswered([entry({ status: 502, reason: "upstream error: reset" }), entry({ status: 500 })])).toBe(true);
  });
});
