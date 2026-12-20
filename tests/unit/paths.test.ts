import type http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { type AccessInput, type AccessResult, compareAccess, type Reached, type Subject } from "@/lib/engine/access";
import { collectionOf, holdsId } from "@/lib/engine/access-parts";
import { joinFindings, type Link, MOST_PATHS, MOST_STEPS, pathsOf, ratePath, type Reported, SHORTEST_VALUE, witness } from "@/lib/engine/paths";
import type { Fact, Severity } from "@/lib/engine/types";
import { createPathsApp, PATHS_STRANGER, PATHS_USERS } from "../fixtures/paths-app.mjs";

const ID = "5d0e7c31-8a44-4f0b-9c1e-27b6a3d9e510";
const OTHER = "e19a4b68-2f73-4c5d-8e06-91c3d7a5f2b4";
const fact = (value = ID, of = "lockers"): Fact => ({ kind: "identifier", value, of });
const gives = (id: string, reader: string | null, value = ID, more: Partial<Reported> = {}): Reported => ({ id, verified: true, scanId: "scan-1", said: [{ reader, facts: { gives: [fact(value)] } }], ...more });
const needs = (id: string, reader: string | null, value = ID, more: Partial<Reported> = {}): Reported => ({ id, verified: true, scanId: "scan-1", said: [{ reader, facts: { needs: [fact(value)] } }], ...more });
const states = (links: Link[]) => links.map((link) => `${link.fromId}>${link.toId} ${link.state}`);

describe("joining what one finding gives to what another needs", () => {
  it("is proven when one scan saw a reader handed the thing and the same reader use it", () => {
    const [link, ...rest] = joinFindings([needs("b", "alice"), gives("a", "alice")]);
    expect(rest).toEqual([]);
    expect(link).toEqual({
      fromId: "a",
      toId: "b",
      state: "proven",
      fact: fact(),
      about: "Alice was handed the identifier of a record (lockers) and used the same one in the next step, in one scan. Nothing else was needed.",
    });
  });

  it("is proven when a visitor was handed it: what a visitor gets, everybody has", () => {
    const [link] = joinFindings([gives("a", null), needs("b", "alice")]);
    expect(link?.state).toBe("proven");
    expect(link?.about).toBe("A visitor was handed the identifier of a record (lockers) and alice used the same one in the next step, in one scan. Nothing else was needed.");
    expect(joinFindings([gives("a", null), needs("b", null)])[0]?.about).toBe("A visitor was handed the identifier of a record (lockers) and used the same one in the next step, in one scan. Nothing else was needed.");
  });

  it("is only supported when another reader used it, or another scan saw it", () => {
    const [other] = joinFindings([gives("a", "bob"), needs("b", "alice")]);
    expect(other?.state).toBe("supported");
    expect(other?.about).toBe("Bob was handed the identifier of a record (lockers), and alice used the same one. Both findings are verified. That bob can use it too was not tested.");
    // What a signed-in reader was handed, a visitor does not have.
    expect(joinFindings([gives("a", "alice"), needs("b", null)])[0]?.state).toBe("supported");
    const [older] = joinFindings([gives("a", "alice", ID, { scanId: "scan-0" }), needs("b", "alice")]);
    expect(older?.state).toBe("supported");
    expect(older?.about).toBe("Alice was handed the identifier of a record (lockers), and the same one opened the next record. Both findings are verified, but not by the same scan, so the one was not seen being used for the other.");
  });

  it("is unproven when the last scan that looked did not see a finding again, however sure it was", () => {
    const sentence = (which: string) => `Alice was handed the identifier of a record (lockers), and the same one opened the next record. The last scan that looked did not see ${which} again, so this path may be closed. It stays until the finding is closed or seen again.`;
    expect(joinFindings([gives("a", "alice", ID, { gone: true }), needs("b", "alice")])[0]).toMatchObject({ state: "unproven", about: sentence("the finding that gives it") });
    expect(joinFindings([gives("a", "alice"), needs("b", "alice", ID, { gone: true })])[0]).toMatchObject({ state: "unproven", about: sentence("the finding that uses it") });
    expect(joinFindings([gives("a", "alice", ID, { gone: true }), needs("b", "alice", ID, { gone: true })])[0]).toMatchObject({ state: "unproven", about: sentence("either finding") });
    // It is said before anything else: a finding that is gone and was never verified is first of all gone.
    expect(joinFindings([gives("a", "alice", ID, { gone: true, verified: false }), needs("b", "alice")])[0]?.about).toBe(sentence("the finding that gives it"));
  });

  it("is unproven when a finding is not verified, and says which", () => {
    const sentence = (which: string) => `Alice was handed the identifier of a record (lockers), and the same one is named where the next record opens. ${which} verified, so this is a possibility and no more.`;
    expect(joinFindings([gives("a", "alice", ID, { verified: false }), needs("b", "alice")])[0]).toMatchObject({ state: "unproven", about: sentence("The finding that gives it is not") });
    expect(joinFindings([gives("a", "alice"), needs("b", "alice", ID, { verified: false })])[0]).toMatchObject({ state: "unproven", about: sentence("The finding that uses it is not") });
    expect(joinFindings([gives("a", "alice", ID, { verified: false }), needs("b", "alice", ID, { verified: false })])[0]).toMatchObject({ state: "unproven", about: sentence("Neither finding is") });
  });

  it("does not join two findings that are not about the very same thing", () => {
    expect(joinFindings([gives("a", "alice"), needs("b", "alice", OTHER)])).toEqual([]);
    // Two that give, two that need, and two that declare nothing: on one target, and unrelated.
    expect(joinFindings([gives("a", "alice"), gives("b", "alice")])).toEqual([]);
    expect(joinFindings([needs("a", "alice"), needs("b", "alice")])).toEqual([]);
    expect(joinFindings([{ id: "a", verified: true, scanId: "scan-1", said: [] }, { id: "b", verified: true, scanId: "scan-1", said: [{ reader: "alice", facts: {} }] }])).toEqual([]);
    // Capitals are a difference: nothing is made alike here.
    expect(joinFindings([gives("a", "alice", ID.toUpperCase()), needs("b", "alice")])).toEqual([]);
  });

  it("does not join on a value that is short enough to be the same by chance", () => {
    expect(SHORTEST_VALUE).toBe(8);
    expect(joinFindings([gives("a", "alice", "1234567"), needs("b", "alice", "1234567")])).toEqual([]);
    expect(joinFindings([gives("a", "alice", "12345678"), needs("b", "alice", "12345678")])).toHaveLength(1);
  });

  it("never lets a finding lead to itself", () => {
    const both: Reported = { id: "a", verified: true, scanId: "scan-1", said: [{ reader: "alice", facts: { gives: [fact()], needs: [fact()] } }] };
    expect(joinFindings([both])).toEqual([]);
    expect(states(joinFindings([both, needs("b", "alice")]))).toEqual(["a>b proven"]);
  });

  it("makes one link for a pair, the surest that anything they declared supports", () => {
    const from: Reported = { id: "a", verified: true, scanId: "scan-1", said: [{ reader: "bob", facts: { gives: [fact(OTHER), fact()] } }, { reader: "alice", facts: { gives: [fact()] } }] };
    const to: Reported = { id: "b", verified: true, scanId: "scan-1", said: [{ reader: "carol", facts: { needs: [fact()] } }, { reader: "alice", facts: { needs: [fact()] } }] };
    expect(states(joinFindings([from, to]))).toEqual(["a>b proven"]);
    expect(states(joinFindings([{ ...from, said: from.said.slice(0, 1) }, to]))).toEqual(["a>b supported"]);
    // Also when the surest is the first that is looked at.
    expect(states(joinFindings([{ ...from, said: [...from.said].reverse() }, { ...to, said: [...to.said].reverse() }]))).toEqual(["a>b proven"]);
  });

  it("names the two observations that the sentence is about: the surest pair, and of several the first by name", () => {
    const said = (reader: string | null, what: "gives" | "needs") => ({ reader, facts: { [what]: [fact()] }, mark: `${reader} ${what}` });
    const from = { id: "a", verified: true, scanId: "scan-1", said: [said("carol", "gives"), said("bob", "gives"), said("alice", "gives")] };
    const to = { id: "b", verified: true, scanId: "scan-1", said: [said("carol", "needs"), said("bob", "needs")] };
    // Three could be shown. Bob and carol are each proven, alice is only supported: bob, the first by name of the surest.
    const pair = witness(from, to);
    expect([pair?.state, pair?.gave.mark, pair?.needed.mark]).toEqual(["proven", "bob gives", "bob needs"]);
    expect(pair?.about).toMatch(/^Bob was handed/);
    // The same two, in whatever order they were stored. And the link says what the pair says.
    expect(witness({ ...from, said: [...from.said].reverse() }, { ...to, said: [...to.said].reverse() })).toEqual(pair);
    expect(joinFindings([from, to])).toEqual([{ fromId: "a", toId: "b", state: "proven", fact: fact(), about: pair?.about }]);
    // A visitor comes before every name.
    const open = witness({ ...from, said: [...from.said, said(null, "gives")] }, to);
    expect([open?.gave.mark, open?.needed.mark]).toEqual(["null gives", "bob needs"]);
    expect(witness(from, { ...to, said: [] })).toBeNull();
    expect(witness(from, from)).toBeNull();
  });

  it("gives the same links whatever the order of the findings", () => {
    const all = [gives("c", "alice", OTHER), needs("d", "alice", OTHER), gives("a", "alice"), needs("b", "alice")];
    expect(states(joinFindings(all))).toEqual(["a>b proven", "c>d proven"]);
    expect(joinFindings([...all].reverse())).toEqual(joinFindings(all));
  });
});

const link = (fromId: string, toId: string, state: Link["state"] = "proven") => ({ fromId, toId, state });

describe("paths", () => {
  it("is each chain of links, as long as it goes", () => {
    expect(pathsOf([link("b", "c"), link("a", "b")])).toEqual([{ steps: ["a", "b", "c"], links: [link("a", "b"), link("b", "c")] }]);
    expect(pathsOf([])).toEqual([]);
  });

  it("is one path for each way on, and never a part of a longer one", () => {
    expect(pathsOf([link("a", "b"), link("b", "c"), link("b", "d")]).map((path) => path.steps.join(""))).toEqual(["abc", "abd"]);
  });

  it("never visits a finding twice, also in a circle", () => {
    expect(pathsOf([link("a", "b"), link("b", "a")]).map((path) => path.steps.join(""))).toEqual(["ab", "ba"]);
    expect(pathsOf([link("a", "b"), link("b", "c"), link("c", "b")]).map((path) => path.steps.join(""))).toEqual(["abc"]);
    // In a circle every finding is a start. One that leads nowhere is no path by itself.
    expect(pathsOf([link("a", "b"), link("b", "a"), link("a", "c")]).map((path) => path.steps.join(""))).toEqual(["bac", "ab", "ac"]);
  });

  it("puts the surest first, then the longest", () => {
    const paths = pathsOf([link("a", "b", "unproven"), link("b", "c", "supported"), link("x", "y"), link("0", "1", "supported")]);
    expect(paths.map((path) => path.steps.join(""))).toEqual(["xy", "abc", "01"]);
  });

  it("stops at a length and at a number", () => {
    const names = "abcdefghij".split("");
    const [long] = pathsOf(names.slice(1).map((name, i) => link(names[i] ?? "", name)));
    expect(long?.steps).toHaveLength(MOST_STEPS);
    expect(pathsOf(Array.from({ length: MOST_PATHS + 5 }, (_, i) => link(`a${String(i).padStart(3, "0")}`, `b${i}`)))).toHaveLength(MOST_PATHS);
  });
});

describe("rating a path", () => {
  const severity: Record<string, Severity> = { a: "low", b: "high", c: "critical" };
  const of = (id: string) => severity[id];

  it("is the highest severity among the findings that its proven links join", () => {
    expect(ratePath({ steps: ["a", "b"], links: [link("a", "b")] }, of)).toBe("high");
    expect(ratePath({ steps: ["a", "b", "c"], links: [link("a", "b"), link("b", "c")] }, of)).toBe("critical");
  });

  it("takes nothing from a link that is not proven, and has no rating without a proven one", () => {
    expect(ratePath({ steps: ["a", "b", "c"], links: [link("a", "b"), link("b", "c", "supported")] }, of)).toBe("high");
    expect(ratePath({ steps: ["a", "b", "c"], links: [link("a", "b", "unproven"), link("b", "c", "supported")] }, of)).toBeNull();
    expect(ratePath({ steps: ["a", "x"], links: [link("a", "x")] }, of)).toBe("low");
  });
});

describe("the parts", () => {
  it("finds an identifier as a whole, not as a part of a longer one", () => {
    expect(holdsId(`{"lockerId":"${ID}"}`, ID)).toBe(true);
    expect(holdsId(`<a href="/lockers/${ID.toUpperCase()}">x</a>`, ID)).toBe(true);
    expect(holdsId(`${ID}`, ID)).toBe(true);
    expect(holdsId(`{"lockerId":"${ID}0"}`, ID)).toBe(false);
    expect(holdsId(`{"lockerId":"a${ID}"}`, ID)).toBe(false);
    expect(holdsId(`{"lockerId":"${ID}-2"}`, ID)).toBe(false);
    expect(holdsId(`{"lockerId":"${OTHER}"}`, ID)).toBe(false);
    expect(holdsId("any thing.", "")).toBe(false);
    // A value is never read as a pattern.
    expect(holdsId("abcdefgh", "a.cdefgh")).toBe(false);
  });

  it("names what a route is about", () => {
    expect(collectionOf("/lockers/{id}")).toBe("lockers");
    expect(collectionOf("/identity/api/v2/vehicle/{id}/location")).toBe("vehicle");
    expect(collectionOf("/api/statement")).toBe("statement");
  });
});

// ---------------------------------------------------------------- the access check, on the planted app

const open: http.Server[] = [];
afterEach(() => {
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});


/** `tamper` changes an answer on its way back: `nth` counts the requests of one reader for one address, the crawl left out. */
async function setup(options: Parameters<typeof createPathsApp>[1] = {}, tamper?: (path: string, nth: number, body: string, board: () => Promise<string>) => string | Promise<string>, outside = "") {
  const app = createPathsApp(0, options);
  const port = await new Promise<number>((resolve) => app.listen(0, "127.0.0.1", () => resolve((app.address() as AddressInfo).port)));
  open.push(app);
  const base = `http://127.0.0.1:${port}`;
  const tokens = new Map<string, string>();
  const subjects: Subject[] = [{ id: null, label: "Signed out", role: "", markers: [] }];
  for (const [name, user] of Object.entries(PATHS_USERS)) {
    const answer = await fetch(`${base}/api/login`, { method: "POST", body: JSON.stringify({ email: name, password: user.password }) });
    tokens.set(name, ((await answer.json()) as { token: string }).token);
    subjects.push({ id: name, label: name, role: "customer", markers: [user.note], username: name, checkUrl: `${base}/me` });
  }
  const asked: string[] = [];
  let crawling = true;
  const send = (as: string | null, url: string, headers: Record<string, string> = {}) => fetch(url, { headers: { ...headers, ...(as ? { authorization: `Bearer ${tokens.get(as)}` } : {}) }, redirect: "manual" });
  const ask: AccessInput["ask"] = async (as, url, headers) => {
    const one = `${as ?? "visitor"} ${new URL(url).pathname}`;
    asked.push(one);
    const answer = await send(as, url, headers);
    const body = await answer.text();
    if (crawling || !tamper) return { status: answer.status, body, contentType: answer.headers.get("content-type") ?? "" };
    const changed = await tamper(new URL(url).pathname, asked.filter((each) => each === one).length, body, async () => (await send(as, `${base}/api/board?with=lockers`)).text());
    return { status: changed === body ? answer.status : 200, body: changed, contentType: changed === body ? (answer.headers.get("content-type") ?? "") : "application/json" };
  };
  const reached: Reached[] = [];
  for (const subject of subjects) {
    const queue = ["/"];
    const seen = new Set<string>();
    for (let path = queue.shift(); path; path = queue.shift()) {
      if (seen.has(path)) continue;
      seen.add(path);
      const answer = await ask(subject.id, base + path, {});
      reached.push({ by: subject.id, url: base + path, status: answer.status, contentType: answer.contentType, headers: {} });
      for (const [, href = ""] of answer.body.matchAll(/href="([^"]+)"/g)) queue.push(href);
    }
  }
  asked.length = 0;
  crawling = false;
  const result = await compareAccess({ baseUrl: `${base}/`, subjects, reached, source: [], rules: [], inScope: (url) => url.startsWith(base) && !(outside && url.includes(outside)), ask });
  return { app, result, asked };
}

const found = (result: AccessResult) => [...new Set(result.findings.map(({ draft }) => `${draft.ruleId} ${new URL(draft.location.value).pathname.replace(/[0-9a-f-]{36}|(?<=\/)\d+$/g, "{id}")}`))].sort();

const handedAt = (result: AccessResult) => [...new Set(result.findings.filter(({ draft }) => draft.ruleId === "access:identifier").map(({ draft }) => new URL(draft.location.value).pathname.replace(/[0-9a-f-]{36}|(?<=\/)\d+$/g, "{id}")))];

/** The findings as the scan would store them and read them back: one for a fingerprint, with what each observation declared. */
function reported(result: AccessResult): { all: Reported[]; route: (id: string) => string } {
  const byPrint = new Map<string, Reported>();
  const routes = new Map<string, string>();
  for (const { draft, as } of result.findings) {
    const one = byPrint.get(draft.fingerprint) ?? { id: draft.fingerprint, verified: draft.verification === "verified", scanId: "scan-1", said: [] };
    if (draft.facts) one.said.push({ reader: as, facts: draft.facts });
    byPrint.set(draft.fingerprint, one);
    routes.set(draft.fingerprint, `${draft.ruleId === "access:identifier" ? "id at " : ""}${new URL(draft.location.value).pathname.replace(/[0-9a-f-]{36}|(?<=\/)\d+$/g, "{id}")}`);
  }
  return { all: [...byPrint.values()], route: (id) => routes.get(id) ?? "" };
}

describe("an identifier that an answer hands out", () => {
  it("is found where it opens a record, joined to that record as proven, and followed through a record that opened", async () => {
    const { app, result } = await setup();
    // The board page hands out the identifiers of the cards, which are there for everybody: no finding of that.
    expect(found(result)).toEqual([
      "access:field /api/cards/{id}",
      "access:identifier /api/board",
      "access:identifier /api/keys/{id}",
      "access:identifier /lockers/{id}/log",
      "access:identifier /shelves/{id}",
      "access:object /api/keys/{id}",
      "access:object /lockers/{id}",
      "access:object /lockers/{id}/log",
      "access:object /shelves/{id}",
    ]);
    // The shelf opens by a number, and the board shows the numbers. A number is easy to guess, so nobody needs to be handed one.
    // The hours of a locker name the locker they were asked for: that repeats the address and hands out nothing.
    // The shelf that opened names the key, and the key that opened names the locker: each hands out the next.
    // A reader's own log names the neighbour's locker.
    expect(handedAt(result).sort()).toEqual(["/api/board", "/api/keys/{id}", "/lockers/{id}/log", "/shelves/{id}"]);
    // The board is one route with two answers, and the table asked each reader for the one without lockers. The other was found all the same: the reader got it in the crawl.
    expect(result.findings.filter(({ draft: one }) => one.ruleId === "access:identifier" && one.location.value.includes("/api/board")).every(({ draft: one }) => one.location.value.endsWith("/api/board?with=lockers"))).toBe(true);

    const handed = result.findings.filter(({ draft }) => draft.ruleId === "access:identifier" && draft.location.value.includes("/api/board"));
    expect(handed.map(({ as, draft }) => `${as} ${draft.facts?.gives?.[0]?.value}`).sort()).toEqual([`alice ${PATHS_USERS.bob.locker}`, `bob ${PATHS_USERS.alice.locker}`]);
    // The board is for every customer: no record had to be opened to read it. A customer is signed in, and that is all it needed.
    expect(handed.every(({ draft }) => JSON.stringify(draft.facts?.needs) === JSON.stringify([{ kind: "role", value: `${new URL(draft.location.value).origin} signed in` }]) && !draft.description.includes("opened without a right"))).toBe(true);
    // The key was a record of bob that alice opened by naming it. What it hands out, it hands to who had the key's identifier.
    const through = result.findings.find(({ draft, as }) => draft.ruleId === "access:identifier" && draft.location.value.includes("/api/keys/") && as === "alice")?.draft;
    expect(through?.facts).toEqual({ gives: [{ kind: "identifier", value: PATHS_USERS.bob.locker, of: "lockers" }], needs: [{ kind: "identifier", value: PATHS_USERS.bob.key, of: "keys" }, { kind: "role", value: `${new URL(through?.location.value ?? "").origin} signed in` }] });
    expect(through?.description).toContain("This answer is itself a record that alice (customer) opened without a right (another finding), so a reader has to name that record first.");
    // Alice's own log hands her the locker of bob. Bob opened that log too, without a right, but alice needed nothing to read what is hers but to be signed in.
    const own = result.findings.filter(({ draft }) => draft.ruleId === "access:identifier" && draft.location.value.endsWith("/log"));
    expect(own.map(({ as, draft }) => `${as} at ${new URL(draft.location.value).pathname.split("/")[2] === PATHS_USERS.alice.locker ? "alice" : "bob"}'s log, needs ${(draft.facts?.needs ?? []).map((need) => need.kind).join("+")}`).sort()).toEqual(["alice at alice's log, needs role", "bob at bob's log, needs role"]);
    expect(own.every(({ draft }) => !draft.description.includes("opened without a right"))).toBe(true);
    const [{ draft } = { draft: undefined }] = handed.filter(({ as }) => as === "alice");
    expect(draft).toMatchObject({
      title: "An answer hands out the identifier that opens another account's record",
      severity: "low",
      confidence: "high",
      verification: "verified",
      cwe: "CWE-200",
      category: "access_control",
      severityReasons: ["The identifier of a record of bob was returned to alice.", "An identifier is not a secret, and by itself it opens nothing.", "Here it is all that a reader needs: /lockers/{id} gives the record to whoever names it."],
    });
    expect(draft?.description).toBe(
      "/api/board returned to alice (customer) the identifier of a record of bob. It was in: notices[].lockerId. With that identifier, /lockers/{id} returns the record, because the server does not check whose it is. The identifier is hard to guess, so an answer like this one is where a reader gets it. It happened twice, and a request for something that does not exist did not show it.",
    );
    expect(draft?.remediation).toContain("Repair the missing check at /lockers/{id} first");
    // The evidence keeps the identifier and nothing else of the answer: no other notice, no other locker.
    const evidence = draft?.evidence.kind === "http" ? draft.evidence : undefined;
    expect(evidence?.highlight).toBe(PATHS_USERS.bob.locker);
    expect(evidence?.response).toContain(PATHS_USERS.bob.locker);
    for (const kept of [PATHS_STRANGER.locker, PATHS_USERS.alice.locker, "kettle", "dave"]) expect(evidence?.response).not.toContain(kept);
    expect(evidence?.request).toContain("(the session of alice)");

    // Every record that opened says what it needed.
    const opened = result.findings.filter(({ draft: one }) => one.ruleId === "access:object");
    // The identifier first. And being signed in, where the reader was: a visitor needs no session.
    const signedIn = { kind: "role" };
    for (const { draft: one } of opened) {
      expect(one.facts?.gives).toBeUndefined();
      expect(one.facts?.needs?.[0]?.kind).toBe("identifier");
      expect(one.facts?.needs?.slice(1).map((need) => need.kind)).toEqual(one.severityReasons[0]?.endsWith("without signing in.") ? [] : [signedIn.kind]);
    }
    expect(opened.map(({ draft: one }) => one.facts?.needs?.[0]?.of).sort()).toEqual(["keys", "keys", "lockers", "lockers", "lockers", "lockers", "shelves", "shelves"]);
    // A card is shared on purpose. Its identifier is nothing that a reader needs to get hold of.
    for (const { draft: one } of result.findings.filter((found) => found.draft.ruleId === "access:field")) expect(one.facts?.needs?.some((need) => need.kind === "identifier") ?? false).toBe(false);

    const { all, route } = reported(result);
    const links = joinFindings(all);
    // One identifier opens two things: two links. Nothing leads to the shelf, which opens by a number, and nothing to the card.
    expect(links.map((one) => `${route(one.fromId)} > ${route(one.toId)} ${one.state}`).sort()).toEqual([
      "id at /api/board > /lockers/{id} proven",
      "id at /api/board > /lockers/{id}/log proven",
      "id at /api/keys/{id} > /lockers/{id} proven",
      "id at /api/keys/{id} > /lockers/{id}/log proven",
      "id at /lockers/{id}/log > /lockers/{id} proven",
      "id at /lockers/{id}/log > /lockers/{id}/log proven",
      "id at /shelves/{id} > /api/keys/{id} proven",
      "id at /shelves/{id} > id at /api/keys/{id} proven",
    ]);
    const paths = pathsOf(links);
    // The longest first: from a shelf with a number that anybody can guess, by way of the key, to the locker.
    const drawn = paths.map((one) => one.steps.map(route).join(" > "));
    expect(drawn.slice(0, 2).sort()).toEqual(["id at /shelves/{id} > id at /api/keys/{id} > /lockers/{id}", "id at /shelves/{id} > id at /api/keys/{id} > /lockers/{id}/log"]);
    expect(drawn.slice(2).sort()).toEqual([
      "id at /api/board > /lockers/{id}",
      "id at /api/board > /lockers/{id}/log",
      "id at /lockers/{id}/log > /lockers/{id}",
      "id at /lockers/{id}/log > /lockers/{id}/log",
      "id at /shelves/{id} > /api/keys/{id}",
    ]);
    const [path] = paths;
    expect(ratePath(path ?? { steps: [], links: [] }, (id) => (route(id).startsWith("id at") ? "low" : "high"))).toBe("high");

    // An identifier that was handed out is compared, and never tried: nobody asked for the stranger's locker or key.
    expect(app.planted.strangerReads).toBe(0);
    expect(app.planted.writes).toBe(0);
  });

  it("asks for nothing new but a second look and a control: two requests more for each reader who was handed one", async () => {
    const [{ asked }, { asked: without }] = [await setup(), await setup({ quiet: true })];
    const count = (list: string[]) => Object.fromEntries([...new Set(list)].sort().map((one) => [one, list.filter((each) => each === one).length]));
    const [here, there] = [count(asked), count(without)];
    expect(Object.keys(here)).toEqual(Object.keys(there));
    // A visitor was refused the board with lockers in the crawl, and is not asked for it here: once, for the table.
    expect(here["visitor /api/board"]).toBe(1);
    const more = (one: string) => [one, (there[one] ?? 0) + 1];
    expect(Object.entries(here).filter(([one, n]) => n !== there[one])).toEqual(["alice /api/board", "alice /api/qaphela-no-such-record", "bob /api/board", "bob /api/qaphela-no-such-record"].map(more));
  });

  it("is no finding when the record does not open: an identifier alone is nothing", async () => {
    const { result } = await setup({ checked: true });
    // The board and the key still show the locker's identifier. The locker asks whose it is, so that is nothing.
    expect(found(result)).toEqual(["access:field /api/cards/{id}", "access:identifier /shelves/{id}", "access:object /api/keys/{id}", "access:object /shelves/{id}"]);
    const { all, route } = reported(result);
    expect(joinFindings(all).map((one) => `${route(one.fromId)} > ${route(one.toId)} ${one.state}`)).toEqual(["id at /shelves/{id} > /api/keys/{id} proven"]);
  });

  it("is no finding where no answer hands it out, and then nothing leads from there", async () => {
    const { result } = await setup({ quiet: true });
    expect(handedAt(result).sort()).toEqual(["/api/keys/{id}", "/lockers/{id}/log", "/shelves/{id}"]);
    const { all, route } = reported(result);
    expect(joinFindings(all).some((one) => route(one.fromId).includes("/api/board"))).toBe(false);
  });

  it("is no finding when the identifier is there once and gone at the second look", async () => {
    const strip = (body: string) => body.replace(/,"lockerId":"[^"]+"/g, "");
    const { result, asked } = await setup({}, (path, nth, body) => (path === "/api/board" && nth >= 4 ? strip(body) : body));
    // The fourth request is the second look: without the change it finds one, as the first test shows.
    expect(asked.filter((one) => one === "alice /api/board")).toHaveLength(4);
    expect(found(result)).not.toContain("access:identifier /api/board");
  });

  it("is no finding when an address that does not exist shows the identifier too", async () => {
    const { result } = await setup({}, (path, _nth, body, board) => (path === "/api/qaphela-no-such-record" ? board() : body));
    expect(found(result)).not.toContain("access:identifier /api/board");
    expect(found(result)).toContain("access:object /lockers/{id}");
  });

  it("is no finding when the control could not be asked", async () => {
    const { result } = await setup({}, undefined, "/api/qaphela-no-such-record");
    expect(found(result)).not.toContain("access:identifier /api/board");
    expect(found(result)).toContain("access:object /lockers/{id}");
  });

  it("is said of a visitor too, when a visitor is handed it", async () => {
    const { result } = await setup({ open: true });
    const handed = result.findings.filter(({ draft }) => draft.ruleId === "access:identifier" && draft.location.value.includes("/api/board"));
    expect(handed.map(({ as }) => as ?? "visitor").sort()).toEqual(["alice", "bob", "visitor", "visitor"]);
    const visitor = handed.find(({ as }) => as === null)?.draft;
    expect(visitor?.severityReasons[0]).toMatch(/^The identifier of a record of (alice|bob) was returned without signing in\.$/);
    expect(visitor?.description).toContain("returned to a visitor who is not signed in the identifier");
    expect(states(joinFindings(reported(result).all))).toHaveLength(8);
  });
});
