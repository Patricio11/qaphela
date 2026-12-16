import { describe, expect, it } from "vitest";
import { type AccessCell, type Answer, compareAccess, type Expectation, type Reached, type Subject } from "@/lib/engine/access";
import { isAdminRoute, isElevated, mayBeMeant, roleReport, standing } from "@/lib/engine/roles";
import { PROFILES } from "@/lib/engine/types";
import { accountView, needsDecision } from "@/lib/findings/access-view";
import { stepsFor } from "@/lib/scan/plan";
import { roleFacts, tokenRoles } from "@/scanner-images/egress-proxy/roles";

/** Identities and roles are both optional, and what is guessed about a role is never a finding (Phase 3G). */

const token = (claims: object) => `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.c2lnbmF0dXJl`;

describe("a scan without identities", () => {
  it("plans no step that needs one, on every profile, and still scans", () => {
    for (const profile of PROFILES) {
      for (const config of [{}, { identities: [] }]) {
        const tools = stepsFor(profile, config).map((step) => step.tool);
        for (const tool of ["sign-in", "session", "access", "writes"]) expect(tools, `${profile} ${tool}`).not.toContain(tool);
        expect(tools).toEqual(expect.arrayContaining(["egress-proxy", "httpx", "katana"]));
      }
    }
  });
});

describe("what an application says about a role", () => {
  it("reads only the fields that name one, in the usual places", () => {
    expect(roleFacts({ name: "Ann", email: "a@b.test", role: "user" })).toEqual([{ field: "role", value: "user" }]);
    expect(roleFacts({ data: { user: { user_role: "ROLE_ADMIN", is_staff: false } } })).toEqual([{ field: "userrole", value: "ROLE_ADMIN" }, { field: "isstaff", value: "false" }]);
    expect(roleFacts({ realm_access: { roles: ["viewer", "editor"] }, "https://shop.test/roles": [{ id: 1, name: "buyer" }] }).map((fact) => fact.value)).toEqual(["viewer", "editor", "buyer"]);
  });
  it("takes nothing from a list of people, from other objects, or that is no name of a role", () => {
    for (const value of [[{ role: "admin" }], { users: [{ role: "admin" }] }, { organisation: { owner: { role: "admin" } } }, { role: "ann@shop.test" }, { role: 7 }, { role: "x".repeat(80) }, "admin", null]) expect(roleFacts(value)).toEqual([]);
  });
  it("reads a token and gives back the role alone", () => {
    const secret = token({ sub: "ann-1", email: "ann@shop.test", role: "admin" });
    const facts = tokenRoles({ cookies: { theme: "dark", sid: "abc" }, headers: { authorization: `Bearer ${secret}` } });
    expect(facts).toEqual([{ field: "role", value: "admin" }]);
    expect(tokenRoles({ cookies: { session: token({ roles: ["member"] }) }, headers: {} })).toEqual([{ field: "roles", value: "member" }]);
    expect(tokenRoles({ cookies: {}, headers: { authorization: "Bearer eyJub.bm90IGpzb24.x", "x-key": "plain" } })).toEqual([]);
  });
});

describe("what kind of account it is", () => {
  const me = (role: string, ...values: string[]) => roleReport({ id: "a", label: "A", role }, [{ where: "The answer at /me", facts: values.map((value) => ({ field: "role", value })) }], []);
  it("follows the evidence, and the more careful one when it disagrees", () => {
    expect(me("", "user").likely).toBe("ordinary");
    expect(me("", "ROLE_USER").likely).toBe("ordinary");
    expect(me("", "siteAdmin").likely).toBe("elevated");
    expect(me("", "user", "admin").likely).toBe("elevated");
    expect(me("", "true").likely).toBe("elevated");
    // A word nobody can place, and a "no", say nothing.
    for (const values of [["partner"], ["user", "partner"], ["false"], []]) expect(me("", ...values).likely).toBeNull();
    expect(me("", "user").evidence).toEqual(["The answer at /me says role: user."]);
  });
  it("counts a link to an administration page, unless a visitor gets it too or the crawl was handed it", () => {
    const reached = (by: string | null, over: Partial<Reached> = {}): Reached => ({ by, url: "http://t.test/admin/users", status: 200, contentType: "text/html", headers: {}, ...over });
    const of = (...list: Reached[]) => roleReport({ id: "a", label: "A", role: "" }, [], list);
    expect(of(reached("a"))).toMatchObject({ likely: "elevated", evidence: ["Links lead it to /admin/users."] });
    for (const list of [[reached("a"), reached(null)], [reached("a", { handed: true })], [reached("a", { status: 403 })], [reached("b")]]) expect(of(...list).likely).toBeNull();
  });
  it("puts the role that a person gave above any evidence", () => {
    expect(standing({ id: "a", role: "user", likely: "elevated" })).toBe("ordinary");
    expect(standing({ id: "a", role: "admin", likely: "ordinary" })).toBe("elevated");
    expect(standing({ id: "a", role: "" })).toBe("unknown");
    expect([isElevated("org_admin"), isElevated("superAdmin"), isElevated("user"), isAdminRoute("/admin/stats"), isAdminRoute("/badminton")]).toEqual([true, true, false, true, false]);
  });
  it("says who may be meant to read a record of somebody else", () => {
    const account = (role: string, likely?: "elevated" | "ordinary") => ({ id: "x", role, ...(likely ? { likely } : {}) });
    expect(mayBeMeant({ id: null, role: "" }, account("user"))).toBe(false);
    expect(mayBeMeant(account("user"), account(""))).toBe(false);
    expect(mayBeMeant(account("", "ordinary"), account(""))).toBe(false);
    expect(mayBeMeant(account(""), account("user"))).toBe(true);
    expect(mayBeMeant(account("", "elevated"), account("user"))).toBe(true);
    expect(mayBeMeant(account("admin"), account("user"))).toBe(true);
    expect(mayBeMeant(account("admin"), account("admin"))).toBe(false);
  });
});

describe("comparing accounts without a role", () => {
  const NOTES = { a: "Marlin Quay 4471", b: "Tern Harbour 9920" };
  /** /orders/{1,2} are a's and b's, open to everybody signed in. /api/v2/orders/{id} checks the owner, v1 does not. */
  function app(as: string | null, path: string): Answer {
    const json = (value: unknown, status = 200): Answer => ({ status, body: JSON.stringify(value), contentType: "application/json" });
    if (as === null) return json({ error: "Sign in" }, 401);
    if (path === "/me") return json({ note: NOTES[as as "a" | "b"] });
    const [, versioned, id] = /^\/(?:api\/(v[12])\/)?orders\/(\d+)$/.exec(path) ?? [];
    const owner = id === "1" ? "a" : id === "2" ? "b" : null;
    if (!owner) return json({ error: "Not found" }, 404);
    if (versioned === "v2" && owner !== as) return json({ error: "Forbidden" }, 403);
    return json({ order: id, note: NOTES[owner] });
  }
  const run = (b: Partial<Subject>, paths: string[], rules: { route: string; subject: string | null; expected: Expectation }[] = []) => {
    const base = "http://t.test";
    const subject = (id: "a" | "b", over: Partial<Subject> = {}): Subject => ({ id, label: `user ${id}`, role: "user", markers: [NOTES[id]], username: id, checkUrl: `${base}/me`, ...over });
    return compareAccess({
      baseUrl: `${base}/`,
      subjects: [{ id: null, label: "Signed out", role: "", markers: [] }, subject("a"), subject("b", b)],
      // Only a's own records were found, so only b reads what is not its own.
      reached: paths.map((path) => ({ by: "a", url: base + path, status: 200, contentType: "application/json", headers: {} })),
      source: [],
      rules,
      inScope: () => true,
      ask: async (as, url) => app(as, new URL(url).pathname),
    });
  };
  const cellOf = (rows: { route: string; cells: AccessCell[] }[], route: string) => rows.find((row) => row.route === route)?.cells.find((cell) => cell.subject === "b");

  it("proves the read where the role or the evidence says it is an ordinary account", async () => {
    for (const who of [{ role: "user" }, { role: "", likely: "ordinary" as const }]) {
      const result = await run(who, ["/orders/1"]);
      expect(result.findings.map((one) => one.as)).toEqual(["user b"]);
      expect(result.waiting).toBe(0);
    }
    expect((await run({ role: "", likely: "ordinary" }, ["/orders/1"])).findings[0]?.draft.description).not.toContain("()");
  });
  it("asks a person where it may be an administrator, and reports nothing", async () => {
    for (const [who, why] of [[{ role: "" }, "No role is set, so it may be meant to."], [{ role: "", likely: "elevated" as const }, "it looks like an administrator"]] as const) {
      const result = await run(who, ["/orders/1"]);
      expect(result.findings).toEqual([]);
      expect(result.waiting).toBe(1);
      const cell = cellOf(result.rows, "/orders/{id}");
      expect(cell).toMatchObject({ outcome: "allowed", foreign: true, proposed: null, finding: null });
      expect(cell?.detail).toContain(why);
      expect(cell && needsDecision(cell, null)).toBe(true);
    }
  });
  it("asks once where a given role does not fit an administration page that links lead to", async () => {
    const asked = async (role: string) => {
      const base = "http://t.test";
      const result = await compareAccess({
        baseUrl: `${base}/`,
        subjects: [{ id: null, label: "Signed out", role: "", markers: [] }, { id: "b", label: "user b", role, markers: [NOTES.b], username: "b" }],
        reached: [{ by: "b", url: `${base}/admin/stats`, status: 200, contentType: "text/html", headers: {} }],
        source: [],
        rules: [],
        inScope: () => true,
        ask: async (as, url) => (as !== null && url.endsWith("/admin/stats") ? { status: 200, body: "<p>Turnover of all customers</p>", contentType: "text/html" } : { status: 404, body: "gone", contentType: "text/html" }),
      });
      const cell = cellOf(result.rows, "/admin/stats");
      return { findings: result.findings.length, ask: cell ? needsDecision(cell, null) : null };
    };
    expect(await asked("user")).toEqual({ findings: 0, ask: true });
    expect(await asked("admin")).toEqual({ findings: 0, ask: false });
  });
  it("goes by what a person then decides", async () => {
    const rule = (expected: Expectation) => [{ route: "/orders/{id}", subject: "b", expected }];
    expect((await run({ role: "" }, ["/orders/1"], rule("refuse"))).findings).toHaveLength(1);
    expect((await run({ role: "" }, ["/orders/1"], rule("allow"))).findings).toHaveLength(0);
  });
  it("proves it without a role where the application refuses the same record at another address", async () => {
    for (const paths of [["/api/v2/orders/1"], ["/api/v1/orders/1", "/api/v2/orders/1"]]) {
      const result = await run({ role: "" }, paths);
      expect(result.findings.map(({ draft }) => new URL(draft.location.value).pathname)).toContain("/api/v1/orders/1");
      expect(cellOf(result.rows, "/api/v1/orders/{id}")?.finding).not.toBeNull();
    }
  });
});

describe("the accounts above the access table", () => {
  const cell = (subject: string, outcome: AccessCell["outcome"]): AccessCell => ({ subject, label: subject, outcome, status: 200, detail: "", confirmed: null, proposed: null, finding: null });
  const rows = [
    { route: "/home", cells: [cell("a", "allowed"), cell("b", "allowed")] },
    { route: "/admin/users", cells: [cell("a", "refused"), cell("b", "allowed")] },
  ];
  const view = (id: string, role: string, likely: "elevated" | "ordinary" | null) => accountView({ id, label: id, role, likely, evidence: [] }, rows);
  it("say what was reached, and never call it a permission", () => {
    expect(view("b", "", "elevated")).toMatchObject({ opened: 2, refused: 0, alone: ["/admin/users"] });
    expect(view("a", "user", null)).toMatchObject({ opened: 1, refused: 1, alone: [], question: null });
  });
  it("ask about a role that is not given, or does not fit", () => {
    expect(view("a", "", null).question).toContain("waits for a decision");
    expect(view("a", "", "elevated").question).toContain("looks like an administrator");
    expect(view("a", "", "ordinary").question).toContain("was judged as one");
    expect(view("a", "user", "elevated").question).toContain("Check it.");
    expect(view("a", "admin", null).question).toContain("every administration page refused it");
    expect(view("b", "admin", "elevated").question).toBeNull();
  });
});
