import { describe, expect, it } from "vitest";
import { ABUSE, abuseLines, checkFixLines, foundLines, labelRouteProblem, labelsAt, marksMatch, marksOf, markWords, MOST_LINKS, onRoute, pathOfLocation, type Placed, reachOf, readRequest, reproduce, type RouteLabel, sayNoReach, sayReach, type Step, tidyRoute } from "@/lib/engine/impact";
import { CATEGORIES, type Evidence, type FindingLocation } from "@/lib/engine/types";

/** Impact on the finding page (ROADMAP, Phase 5): the labels of a person, the trace to them, and the words that no tool supplies. */

const at = (path: string): FindingLocation => ({ kind: "url", value: `http://shop.test${path}`, method: "GET" });
const label = (kind: RouteLabel["kind"], route: string, id = `${kind}:${route}`): RouteLabel => ({ id, kind, route, note: null });
const finding = (id: string, path: string): Placed => ({ id, title: `Finding ${id}`, location: at(path) });
const link = (fromId: string, toId: string, state: Step["state"] = "proven"): Step => ({ fromId, toId, state });

describe("a route that a person labels", () => {
  it("is a path, with a part in braces or a star for any one part", () => {
    for (const route of ["/", "/checkout", "/orders/{id}/pay", "/api/*/admin", "/a-b_c.d"]) expect(labelRouteProblem(route), route).toBeNull();
  });
  it("is refused with a reason when it is no path", () => {
    expect(labelRouteProblem("checkout")).toContain("starts with /");
    expect(labelRouteProblem("/a?b=1")).toContain("query string");
    expect(labelRouteProblem("/a b")).toContain("spaces");
    expect(labelRouteProblem("/a/../b")).toContain("..");
    expect(labelRouteProblem("/orders/{id")).toContain("not a part of a path");
    expect(labelRouteProblem("/orders/x*")).toContain("not a part of a path");
    expect(labelRouteProblem(`/${"a".repeat(200)}`)).toContain("200");
  });
  it("is the same with a slash at its end and without", () => {
    expect([tidyRoute("/checkout/"), tidyRoute(" /checkout "), tidyRoute("/"), tidyRoute("//")]).toEqual(["/checkout", "/checkout", "/", "/"]);
  });
  it("holds everything at it and under it, by whole parts", () => {
    expect(onRoute("/admin", "/admin")).toBe(true);
    expect(onRoute("/admin", "/admin/users/7")).toBe(true);
    expect(onRoute("/admin", "/admin/")).toBe(true);
    expect(onRoute("/admin", "/administrator")).toBe(false);
    expect(onRoute("/admin", "/api/admin")).toBe(false);
    expect(onRoute("/admin", "/Admin")).toBe(false);
    expect(onRoute("/admin/users", "/admin")).toBe(false);
    expect(onRoute("/", "/anything/at/all")).toBe(true);
  });
  it("lets a part in braces or a star stand for one part and no more", () => {
    expect(onRoute("/orders/{id}/pay", "/orders/12/pay")).toBe(true);
    expect(onRoute("/orders/{id}/pay", "/orders/12/pay/confirm")).toBe(true);
    expect(onRoute("/orders/{id}/pay", "/orders/12/view")).toBe(false);
    expect(onRoute("/orders/*/pay", "/orders/12/13/pay")).toBe(false);
    expect(onRoute("/orders/{id}", "/orders")).toBe(false);
  });
  it("is matched against the path of an address, without its query", () => {
    expect(onRoute("/search", "/search?q=/admin")).toBe(true);
    expect(onRoute("/admin", "/search?q=/admin")).toBe(false);
    expect(pathOfLocation({ kind: "url", value: "http://shop.test/a/b?c=1#d" })).toBe("/a/b");
    expect(pathOfLocation({ kind: "url", value: "/a/b?c=1" })).toBe("/a/b");
    expect(pathOfLocation({ kind: "url", value: "not an address" })).toBeNull();
    expect(pathOfLocation({ kind: "package", value: "lodash" })).toBeNull();
    expect(pathOfLocation({ kind: "file", value: "admin/index.php" })).toBeNull();
    expect(pathOfLocation({ kind: "host", value: "shop.test", port: 22 })).toBeNull();
  });
  it("says nothing about a finding of a file, a package or a host", () => {
    expect(labelsAt({ kind: "file", value: "/admin/index.php" }, [label("admin", "/admin")])).toEqual([]);
  });
});

describe("what a list shows of what a finding reaches", () => {
  const [pay, admin, people] = [label("payments", "/checkout"), label("admin", "/admin"), label("personal_data", "/api/users/{id}")];
  const leads = (to: RouteLabel, state: Step["state"]) => ({ label: to, how: "leads" as const, to: finding("z", "/x"), steps: 1, state });

  it("one mark for each kind of label: at a route before leading to one, and of several paths the surest", () => {
    expect(marksOf([])).toEqual([]);
    expect(marksOf([leads(pay, "unproven"), { label: pay, how: "at" }, leads(pay, "proven")])).toEqual([{ kind: "payments", how: "at" }]);
    expect(marksOf([leads(admin, "unproven"), leads(admin, "supported"), leads(people, "proven"), leads(pay, "unproven")])).toEqual([
      { kind: "payments", how: "leads", state: "unproven" },
      { kind: "personal_data", how: "leads", state: "proven" },
      { kind: "admin", how: "leads", state: "supported" },
    ]);
  });

  it("the words never say more than the path does", () => {
    expect(markWords({ kind: "payments", how: "at" })).toEqual({ short: "Payments", long: "It is at a route that a person labelled Payments." });
    expect(markWords({ kind: "admin", how: "leads", state: "proven" }).short).toBe("Leads to Admin");
    for (const state of ["supported", "unproven"] as const) {
      expect(markWords({ kind: "admin", how: "leads", state })).toEqual({ short: "May lead to Admin", long: "An attack path leads from it to a finding at a route that a person labelled Admin. A step of that path is not proven." });
    }
  });

  it("the filter asks for a kind of label, or for any", () => {
    const marks = marksOf([{ label: pay, how: "at" }]);
    expect(marksMatch(marks, "payments")).toBe(true);
    expect(marksMatch(marks, "admin")).toBe(false);
    expect(marksMatch(marks, "any")).toBe(true);
    expect(marksMatch([], "any")).toBe(false);
  });
});

describe("what a finding reaches", () => {
  const labels = [label("payments", "/checkout"), label("admin", "/admin"), label("personal_data", "/api/users/{id}")];
  it("is the route it is at, under every label that route has", () => {
    const both = [...labels, label("personal_data", "/checkout")];
    expect(reachOf(finding("a", "/checkout/pay"), both, [], []).map((one) => [one.how, one.label.kind])).toEqual([["at", "payments"], ["at", "personal_data"]]);
    expect(reachOf(finding("a", "/api/users/7"), labels, [], []).map((one) => one.label.kind)).toEqual(["personal_data"]);
  });
  it("is nothing for a finding elsewhere that leads nowhere, and nothing on a target without labels", () => {
    expect(reachOf(finding("a", "/about"), labels, [finding("b", "/admin")], [])).toEqual([]);
    expect(reachOf(finding("a", "/admin"), [], [finding("b", "/admin")], [link("a", "b")])).toEqual([]);
  });
  it("is the route of a finding it leads to, with how sure the path is", () => {
    const all = [finding("a", "/api/orders"), finding("b", "/admin/orders/7")];
    expect(reachOf(all[0]!, labels, all, [link("a", "b")])).toEqual([{ label: labels[1], how: "leads", to: all[1], steps: 1, state: "proven" }]);
    expect(reachOf(all[0]!, labels, all, [link("a", "b", "unproven")])[0]).toMatchObject({ state: "unproven" });
    // The other way round is no reach: what leads to this finding is not what this finding reaches.
    expect(reachOf(all[1]!, labels, all, [link("a", "b")]).map((one) => one.how)).toEqual(["at"]);
  });
  it("follows a path of several links, which is as sure as its weakest", () => {
    const all = [finding("a", "/x"), finding("b", "/y"), finding("c", "/checkout")];
    expect(reachOf(all[0]!, labels, all, [link("a", "b"), link("b", "c", "supported")])).toEqual([{ label: labels[0], how: "leads", to: all[2], steps: 2, state: "supported" }]);
  });
  it("takes the surest of several paths, and of paths as sure the shortest", () => {
    const all = [finding("a", "/x"), finding("b", "/y"), finding("c", "/checkout")];
    // Straight there and unproven, or round by b and proven.
    expect(reachOf(all[0]!, labels, all, [link("a", "c", "unproven"), link("a", "b"), link("b", "c")])[0]).toMatchObject({ steps: 2, state: "proven" });
    expect(reachOf(all[0]!, labels, all, [link("a", "c"), link("a", "b"), link("b", "c")])[0]).toMatchObject({ steps: 1, state: "proven" });
  });
  it("ends in a circle of links, never names the finding itself, and goes no further than the most links", () => {
    const circle = [finding("a", "/admin"), finding("b", "/y")];
    expect(reachOf(circle[0]!, labels, circle, [link("a", "b"), link("b", "a")]).map((one) => one.how)).toEqual(["at"]);
    const chain = Array.from({ length: MOST_LINKS + 2 }, (_, n) => finding(`f${n}`, n === MOST_LINKS + 1 ? "/admin" : n === MOST_LINKS ? "/checkout" : `/p${n}`));
    const links = chain.slice(1).map((one, n) => link(chain[n]!.id, one.id));
    expect(reachOf(chain[0]!, labels, chain, links).map((one) => [one.label.kind, one.steps])).toEqual([["payments", MOST_LINKS]]);
  });
  it("lists the surest first", () => {
    const all = [finding("a", "/x"), finding("b", "/admin"), finding("c", "/checkout")];
    expect(reachOf(all[0]!, labels, all, [link("a", "b", "unproven"), link("a", "c", "proven")]).map((one) => one.state)).toEqual(["proven", "unproven"]);
  });
  it("is said in a sentence that names the label and who gave it", () => {
    expect(sayReach({ label: labels[0]!, how: "at" })).toBe("This finding is at /checkout, which a person labelled Payments.");
    expect(sayReach({ label: labels[1]!, how: "leads", to: finding("b", "/admin"), steps: 1, state: "proven" })).toBe("In one step it leads to a finding at /admin, which a person labelled Admin. Every step of that path is proven.");
    expect(sayReach({ label: labels[2]!, how: "leads", to: finding("b", "/api/users/7"), steps: 3, state: "unproven" })).toBe(
      "In 3 steps it leads to a finding at /api/users/{id}, which a person labelled Personal data. A step of that path is not proven, so this is a possibility and no more.",
    );
  });
  it("is said to be nothing without saying that the finding is harmless", () => {
    expect(sayNoReach(at("/about"), [])).toMatch(/^Nobody has said yet what matters on this target\./);
    expect(sayNoReach(at("/about"), labels)).toBe("This finding is at no labelled route, and no path of findings leads from it to one. That says where it is. It does not say that it is harmless.");
    expect(sayNoReach({ kind: "package", value: "lodash" }, labels)).toMatch(/^This finding is about a file, a package or a host/);
  });
});

describe("how it was found", () => {
  it("says how each tool comes to a finding, and names its rule where the tool has many", () => {
    const lines = foundLines([{ tool: "zap", ruleId: "zap:10038", identity: null }, { tool: "nuclei", ruleId: "nuclei:git-config", identity: null }], { verification: "unverified" });
    expect(lines).toEqual([
      "nuclei reported it by its template git-config: it asked for what the template names and compared the answer with what the template expects.",
      "OWASP ZAP reported it by its rule 10038. On the Standard profile ZAP only reads the answers that the crawl got. On Deep its active rules also send crafted requests.",
      "It was seen as a visitor: nobody was signed in.",
      "No second method has tested it. What the tool reported is all there is.",
    ]);
  });
  it("says who was signed in", () => {
    const seen = (identities: (string | null)[]) => foundLines(identities.map((identity) => ({ tool: "access", ruleId: "access:object", identity })), { verification: "verified" }).at(-2);
    expect(seen(["bob", "alice", "bob"])).toBe("It was seen signed in as alice, bob, and not as a visitor.");
    expect(seen([null, "alice"])).toBe("It was seen as a visitor, and also signed in as alice.");
  });
  it("puts the second method last and does not count it as who saw the finding", () => {
    const lines = foundLines([{ tool: "verifier", ruleId: "verifier:browser", identity: null }, { tool: "zap", ruleId: "zap:40012", identity: "alice" }], { verification: "verified" });
    expect(lines.map((line) => line.split(" ").slice(0, 3).join(" "))).toEqual(["OWASP ZAP reported", "The verification stage", "It was seen", "A second method"]);
    expect(lines[2]).toBe("It was seen signed in as alice, and not as a visitor.");
    expect(lines[3]).toBe("A second method found it again, so it is verified.");
  });
  it("says when nothing showed the flaw itself, and when a second method did not find it", () => {
    const lines = foundLines([{ tool: "httpx", ruleId: "httpx:server-header", identity: null }], { verification: "refuted", restsOn: "version" });
    expect(lines).toContain("Nothing showed the flaw itself. The finding rests on a version number that the target named.");
    expect(lines.at(-1)).toMatch(/^A second method looked and did not find it again\./);
  });
  it("names a tool it has no words for, and says no more of it", () => {
    expect(foundLines([{ tool: "newtool", ruleId: "newtool:r1", identity: null }, { tool: "newtool", ruleId: "r2", identity: null }], { verification: "unverified" })[0]).toBe("The tool newtool reported it by its rule r1, r2.");
  });
});

describe("how it could be abused", () => {
  it("has words for every category, about the kind and never about a target", () => {
    for (const category of CATEGORIES) {
      expect(ABUSE[category].length, category).toBeGreaterThan(40);
      expect(ABUSE[category]).not.toMatch(/this target|your /i);
    }
  });
  it("says who can reach it, and that its worth here is not guessed", () => {
    expect(abuseLines({ category: "xss" }, [{ tool: "zap", ruleId: "zap:40012", identity: null }], 0)).toEqual([
      ABUSE.xss,
      "A visitor who is not signed in saw it, so whoever can reach the address can try the same.",
      "That is what a weakness of this kind allows in general. Qaphela does not guess what it is worth on this target.",
    ]);
    expect(abuseLines({ category: "access_control" }, [{ tool: "access", ruleId: "access:object", identity: "bob" }, { tool: "verifier", ruleId: "verifier:fetch", identity: null }], 2)).toEqual([
      ABUSE.access_control,
      "It was seen only signed in as bob. An attacker needs such an account first, or another way in.",
      "That is what a weakness of this kind allows in general. What it reaches on this target, by the labels a person gave its routes, is listed below.",
    ]);
  });
});

describe("how to reproduce it safely", () => {
  const http = (request: string, identity: string | null = null) => ({ evidence: { kind: "http", request, response: "HTTP 200" } as Evidence, identity });
  const here = { location: at("/api/me") };
  it("reads a request as a scanner wrote it and as our own checks write it", () => {
    expect(readRequest("GET http://shop.test/a?b=1 HTTP/1.1\nhost: shop.test\nuser-agent: x", null)).toMatchObject({ method: "GET", url: "http://shop.test/a?b=1", session: null, hasBody: false });
    expect(readRequest("GET /api/keys/7 HTTP/1.1\nhost: shop.test\n(the session of alice)", "http://shop.test")).toMatchObject({ url: "http://shop.test/api/keys/7", session: "alice", headers: [["host", "shop.test"]] });
    expect(readRequest('POST /api/notes HTTP/1.1\nhost: a\n\n{"title":"x"}', "http://a")).toMatchObject({ method: "POST", hasBody: true });
    expect(readRequest("GET /a HTTP/1.1", null)).toMatchObject({ url: null });
    expect(readRequest("(the sign-in of alice, with a code that had just been used)", "http://a")).toBeNull();
  });
  it("gives a command for a request that reads, with the headers that are its own and no others", () => {
    const made = reproduce(here, [http("GET http://shop.test/api/me HTTP/1.1\nhost: shop.test\nuser-agent: Mozilla/5.0\naccept: */*\nx-forwarded-for: 127.0.0.1\npragma: no-cache")]);
    expect(made.command).toBe("curl -i -s -H 'x-forwarded-for: 127.0.0.1' 'http://shop.test/api/me'");
    expect(made.lines[0]).toMatch(/^This GET request only reads\. curl prints the answer and runs nothing that is in it\./);
    expect(made.lines.at(-1)).toBe("Send it only to a target that you may test, and no more often than you need to.");
  });
  it("never prints a credential, and says whose session the request needs", () => {
    const made = reproduce(here, [http("GET /api/me HTTP/1.1\nhost: shop.test\ncookie: sid=abc\nauthorization: Bearer abc\nx-api-key: k\n(the session of alice)")]);
    expect(made.command).toBe("curl -i -s 'http://shop.test/api/me'");
    expect(made.lines).toContain("It was seen signed in as alice. The command holds no credential: add the session of that account yourself, from your own browser.");
  });
  it("takes a visitor's request before one that needs a session", () => {
    const made = reproduce(here, [http("GET /api/me HTTP/1.1\n(the session of alice)", "alice"), http("GET /api/public HTTP/1.1\n(no session)")]);
    expect(made.command).toBe("curl -i -s 'http://shop.test/api/public'");
    expect(made.lines.join(" ")).not.toContain("alice");
  });
  it("keeps a script in an address as text that a shell does not run", () => {
    const made = reproduce(here, [http("GET http://shop.test/search?q=<script>alert('1')</script>&x=$(id) HTTP/1.1")]);
    expect(made.command).toBe(`curl -i -s 'http://shop.test/search?q=<script>alert('\\''1'\\'')</script>&x=$(id)'`);
  });
  it("uses the flags of HEAD and OPTIONS", () => {
    expect(reproduce(here, [http("HEAD /a HTTP/1.1")]).command).toBe("curl -I -s 'http://shop.test/a'");
    expect(reproduce(here, [http("OPTIONS /a HTTP/1.1")]).command).toBe("curl -i -s -X OPTIONS 'http://shop.test/a'");
  });
  it("gives no command for a request that can change something", () => {
    for (const request of ["POST /api/notes HTTP/1.1\nhost: a\n\n{}", "DELETE /api/clips?id=124 HTTP/1.1", "PUT /a HTTP/1.1", "GET /a HTTP/1.1\nhost: a\n\nbody"]) {
      const made = reproduce(here, [http(request)]);
      expect(made.command, request).toBeNull();
      expect(made.lines[0]).toContain("Qaphela gives no command for it.");
    }
  });
  it("gives no command when a secret was redacted from the request", () => {
    expect(reproduce(here, [http("GET http://shop.test/reset?token=**** HTTP/1.1")]).command).toBeNull();
    const made = reproduce(here, [http("GET /a HTTP/1.1\nx-internal: ****")]);
    expect(made.command).toBeNull();
    expect(made.lines[0]).toContain("held a secret, which was redacted");
  });
  it("gives no command when the address is not known", () => {
    expect(reproduce({ location: { kind: "host", value: "shop.test", port: 443 } }, [http("GET /a HTTP/1.1")]).command).toBeNull();
  });
  it("says where to look for a package and for a line of source, and sends nothing", () => {
    expect(reproduce({ location: { kind: "package", value: "lodash" } }, [{ evidence: { kind: "package", name: "lodash", version: "4.17.20" }, identity: null }])).toEqual({
      command: null,
      lines: ["Look for lodash at version 4.17.20 in the lockfile of the project's source. Nothing has to be sent to the target."],
    });
    expect(reproduce({ location: { kind: "file", value: "src/a.ts" } }, [{ evidence: { kind: "code", path: "src/a.ts", startLine: 10, snippet: "x", flaggedLine: 12 }, identity: null }]).lines[0]).toBe(
      "Open src/a.ts at line 12 in the project's source. Nothing has to be sent to the target.",
    );
  });
  it("says so when the evidence holds no request", () => {
    const made = reproduce(here, [{ evidence: { kind: "text", text: "Seen." }, identity: null }]);
    expect(made.command).toBeNull();
    expect(made.lines[0]).toContain("It holds no single request that could be sent again");
  });
});

describe("how to check the fix", () => {
  it("points to the retest where one can run, and says what it does not show", () => {
    const lines = checkFixLines({ ok: true, steps: ["headers", "config"] }, { verification: "unverified" });
    expect(lines[0]).toBe('After the fix, press "Test this finding again". It runs the steps headers, config that reported it, as a visitor, and says whether the finding was seen again.');
    expect(lines[1]).toContain("says so only for what it asked");
    expect(lines.at(-1)).toMatch(/^Qaphela changes no status by itself/);
    expect(checkFixLines({ ok: true, steps: ["headers"] }, { verification: "unverified" })[0]).toContain("It runs the step headers that");
  });
  it("says why no retest can run, and that a scan shows a fix only where it looked", () => {
    const lines = checkFixLines({ ok: false, why: "ZAP reported it, and a retest cannot run ZAP." }, { verification: "verified" });
    expect(lines[0]).toBe("A retest cannot run for this finding. ZAP reported it, and a retest cannot run ZAP.");
    expect(lines[1]).toContain("Where the scan did not look, the comparison says so, and nothing is shown to be fixed.");
    expect(lines[2]).toBe("It was verified by a second method, and the same scan runs that method again.");
    expect(checkFixLines(null, { verification: "unverified" })[0]).toBe("A retest cannot run for this finding.");
  });
});
