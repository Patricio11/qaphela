import { describe, expect, it } from "vitest";
import { cookieProbeUrl, cookiesRead, COOKIE_SCRIPTS_READ, declaredBy, MOST_COOKIES, originOf, roleAt, RUNS_A_SCRIPT, scriptAt, sessionIn, sessionNeeds } from "@/lib/engine/path-facts";
import { joinFindings, pathsOf, ratePath, type Reported } from "@/lib/engine/paths";
import { type CheckedSession, sessionDrafts } from "@/lib/engine/session-findings";
import type { FindingLocation, Severity } from "@/lib/engine/types";
import { markerUrl, verdictDraft } from "@/lib/engine/verify";

const ORIGIN = "http://shop.test";
const at = (path: string, param?: string): FindingLocation => ({ kind: "url", value: `${ORIGIN}${path}`, method: "GET", ...(param ? { param } : {}) });

describe("what a finding of a scanner gives and needs, by a table", () => {
  it("a script in a page gives a script that runs in the pages of that origin", () => {
    for (const rule of [...RUNS_A_SCRIPT, "zap:40012-2"]) expect(declaredBy(rule, at("/search?q=x", "q")), rule).toEqual({ gives: [{ kind: "script", value: ORIGIN }] });
  });

  it("a cookie that scripts can read needs such a script, and gives the session of that cookie", () => {
    for (const rule of [...COOKIE_SCRIPTS_READ, "zap:10010-1"]) {
      expect(declaredBy(rule, at("/", "sid")), rule).toEqual({ needs: [{ kind: "script", value: ORIGIN }], gives: [{ kind: "session", value: `${ORIGIN} sid`, of: "sid" }] });
    }
    // Without the name of the cookie it is nobody's cookie in particular.
    expect(declaredBy("zap:10010", at("/"))).toBeUndefined();
  });

  it("a rule that is not in the table declares nothing, and neither does a finding that is at no address", () => {
    for (const rule of ["zap:10038", "zap:400120", "zap:4001", "nuclei:git-config", "headers:cookie-secure", "session:logout", "verifier:browser"]) expect(declaredBy(rule, at("/", "sid")), rule).toBeUndefined();
    expect(declaredBy("zap:40012", { kind: "host", value: "shop.test", port: 443, protocol: "tls" })).toBeUndefined();
    expect(declaredBy("zap:40012", { kind: "url", value: "not an address" })).toBeUndefined();
    expect(originOf({ kind: "url", value: "ftp://shop.test/a" })).toBeNull();
  });

  it("the session check says which cookie is the session, and only its sign-out finding needs it", () => {
    const checked: CheckedSession = { cookies: [{ name: "sid", attributes: ["Path=/"], needed: true }, { name: "theme", attributes: [], needed: false }], credentials: [], fixation: null, logout: { path: "/logout", method: "GET", status: 302, ended: false } };
    const drafts = sessionDrafts(checked, { label: "alice", checkUrl: `${ORIGIN}/account`, loginUrl: `${ORIGIN}/login` });
    expect(drafts.find((one) => one.ruleId === "session:logout")?.facts).toEqual({ needs: [{ kind: "session", value: `${ORIGIN} sid`, of: "sid" }] });
    // The cookie of the session, which scripts can read: it needs a script, and gives the session and being signed in.
    expect(drafts.find((one) => one.ruleId === "session:cookie-httponly")?.facts).toEqual({ needs: [scriptAt(ORIGIN)], gives: [sessionIn(ORIGIN, "sid"), roleAt(ORIGIN)] });
    expect(drafts.filter((one) => !["session:logout", "session:cookie-httponly"].includes(one.ruleId)).every((one) => one.facts === undefined)).toBe(true);
    // A session in a header: no cookie holds it, so nothing is declared.
    const token = sessionDrafts({ ...checked, cookies: [] }, { label: "alice", checkUrl: `${ORIGIN}/account`, loginUrl: `${ORIGIN}/login` });
    expect(token.find((one) => one.ruleId === "session:logout")?.facts).toBeUndefined();
    expect(sessionNeeds(ORIGIN, ["b", "a", "b"])).toEqual({ needs: [sessionIn(ORIGIN, "a"), sessionIn(ORIGIN, "b")] });
  });
});

describe("the page loaded once more, to see which cookies the script reads", () => {
  const marked = markerUrl(`${ORIGIN}/search?q=%3C%2Fp%3E%3Cscript%3Ealert(1)%3B%3C%2Fscript%3E%3Cp%3E&page=2`, "q", [10_007, 99_991]);

  it("the same script, changed so that it writes the cookies down, with no quote in it", () => {
    const again = cookieProbeUrl(marked?.url ?? "", "q");
    expect(new URL(again ?? "").searchParams.get("q")).toBe("</p><script>document.documentElement.dataset.qaphelaCookies=document.cookie;</script><p>");
    expect(new URL(again ?? "").searchParams.get("page")).toBe("2");
    expect(again).not.toMatch(/['"`]/);
  });

  it("nothing is sent where the mark is not in the address", () => {
    expect(cookieProbeUrl(`${ORIGIN}/search?q=tea`, "q")).toBeNull();
    expect(cookieProbeUrl(marked?.url ?? "", "other")).toBeNull();
    expect(cookieProbeUrl("not an address", "q")).toBeNull();
  });

  it("only the names are kept", () => {
    const dom = '<html data-qaphela-cookies="sid=s%3A4f9a; theme=dark; sid=again; =odd; bad name=1"><head></head><body></body></html>';
    expect(cookiesRead(dom)).toEqual(["sid", "theme"]);
    expect(JSON.stringify(cookiesRead(dom))).not.toContain("4f9a");
    // The script ran and there is no cookie that it can read.
    expect(cookiesRead('<html data-qaphela-cookies=""><body></body></html>')).toEqual([]);
    // The script did not write anything down: nothing is known.
    expect(cookiesRead("<html><body></body></html>")).toBeNull();
    expect(cookiesRead(null)).toBeNull();
    const many = `<html data-qaphela-cookies="${Array.from({ length: 40 }, (_, n) => `c${n}=1`).join("; ")}">`;
    expect(cookiesRead(many)).toHaveLength(MOST_COOKIES);
  });

  it("the verifier stores what the browser showed with its own observation", () => {
    const stored = { fingerprint: "f", title: "Cross Site Scripting (Reflected)", category: "xss" as const, cwe: "CWE-79", severity: "high" as const, severityReasons: [], confidence: "medium" as const, location: at("/search", "q"), description: "", remediation: "", references: [] };
    const probe = { method: "script" as const, fingerprint: "f", url: marked?.url ?? "", param: "q", expected: marked?.expected ?? "", rule: "zap:40012" };
    const facts = { gives: [scriptAt(ORIGIN)], shown: [sessionIn(ORIGIN, "sid")] };
    expect(verdictDraft(stored, probe, { verification: "verified", reason: "r", evidence: [] }, facts).facts).toEqual(facts);
    expect(verdictDraft(stored, probe, { verification: "verified", reason: "r", evidence: [] }).facts).toBeUndefined();
  });
});

describe("a path through a script and a session", () => {
  const xss = (more: Partial<Reported> = {}, shown: string[] = []): Reported => ({ id: "a-xss", verified: true, scanId: "scan-1", said: [{ reader: null, facts: { gives: [scriptAt(ORIGIN)] } }, ...(shown.length > 0 ? [{ reader: null, facts: { gives: [scriptAt(ORIGIN)], shown: shown.map((name) => sessionIn(ORIGIN, name)) } }] : [])], ...more });
  const cookie = (name = "sid", more: Partial<Reported> = {}): Reported => ({ id: `b-cookie-${name}`, verified: true, scanId: "scan-1", said: [{ reader: "alice", facts: declaredBy("session:cookie-httponly", at("/login", name)) ?? {} }], ...more });
  const logout = (more: Partial<Reported> = {}): Reported => ({ id: "c-logout", verified: true, scanId: "scan-1", said: [{ reader: "alice", facts: sessionNeeds(ORIGIN, ["sid"]) ?? {} }], ...more });
  const states = (findings: Reported[]) => joinFindings(findings).map((link) => `${link.fromId}>${link.toId} ${link.state}`);

  it("three findings stand in one path: the script, the cookie it can read, the session that does not end", () => {
    const links = joinFindings([logout(), cookie(), xss()]);
    expect(links.map((link) => `${link.fromId}>${link.toId} ${link.state}`)).toEqual(["a-xss>b-cookie-sid supported", "b-cookie-sid>c-logout supported"]);
    expect(links[0]?.about).toBe(`A script that an attacker gets into a page of ${ORIGIN} can read the cookie sid, which is not kept from scripts. Both findings are verified. That a script in the page reads this cookie was not seen in a browser.`);
    expect(links[1]?.about).toBe(`A script can read the cookie sid of ${ORIGIN}, and the session of the next finding is held in that cookie. Both findings are verified. No check takes a session from one browser to another, so that the one is used for the other was not seen.`);
    expect(pathsOf(links).map((path) => path.steps)).toEqual([["a-xss", "b-cookie-sid", "c-logout"]]);
  });

  it("the first link is proven when the browser that ran the script read that very cookie, in the same scan", () => {
    const links = joinFindings([xss({}, ["sid", "theme"]), cookie(), logout()]);
    expect(links[0]?.state).toBe("proven");
    expect(links[0]?.about).toBe(`A browser ran the script of the first finding in a page of ${ORIGIN}, and that script read the cookie sid, in one scan. Only the name of the cookie was kept.`);
    // Another cookie was read, or it was another scan: not proven.
    expect(states([xss({}, ["theme"]), cookie()])).toEqual(["a-xss>b-cookie-sid supported"]);
    expect(states([xss({ scanId: "scan-0" }, ["sid"]), cookie()])).toEqual(["a-xss>b-cookie-sid supported"]);
    expect(joinFindings([xss({ scanId: "scan-0" }, ["sid"]), cookie()])[0]?.about).toContain("but not by the same scan");
  });

  it("a link through a session is never proven, and a path is rated by its proven links alone", () => {
    const links = joinFindings([xss({}, ["sid"]), cookie(), logout()]);
    expect(links.map((link) => link.state)).toEqual(["proven", "supported"]);
    const severity: Record<string, Severity> = { "a-xss": "high", "b-cookie-sid": "medium", "c-logout": "critical" };
    const [path] = pathsOf(links);
    // The sign-out finding is joined by a link that is not proven, so its severity does not count.
    expect(path ? ratePath(path, (id) => severity[id]) : null).toBe("high");
  });

  it("a finding that is not verified, or that a later scan did not see, makes the link a possibility", () => {
    expect(states([xss({ verified: false }, ["sid"]), cookie()])).toEqual(["a-xss>b-cookie-sid unproven"]);
    expect(joinFindings([xss({ verified: false }), cookie()])[0]?.about).toContain("The first finding is not verified, so this is a possibility and no more.");
    expect(joinFindings([cookie("sid", { gone: true }), logout()])[0]?.about).toContain("The last scan that looked did not see the first finding again, so this path may be closed.");
    expect(states([cookie("sid", { verified: false }), logout({ verified: false })])).toEqual(["b-cookie-sid>c-logout unproven"]);
  });

  it("nothing is joined across origins, or between two cookies of different names", () => {
    const elsewhere: Reported = { id: "a-xss", verified: true, scanId: "scan-1", said: [{ reader: null, facts: { gives: [scriptAt("http://other.test")] } }] };
    expect(joinFindings([elsewhere, cookie()])).toEqual([]);
    expect(joinFindings([cookie("theme"), logout()])).toEqual([]);
    // A script does not lead to the session finding by itself: the cookie that can be read stands between them.
    expect(joinFindings([xss(), logout()])).toEqual([]);
  });
});
