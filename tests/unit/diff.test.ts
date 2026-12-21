import { describe, expect, it } from "vitest";
import { compareScans, CRAWL, HANDED_THE_CRAWL, MOST_PLACES, placeAsked, placeOf, placesAsked, sayCompared, sayNeedsALook, type ScanSeen, ranAs, SECOND_LOOK, type Sighting, type StepRan, whyNotLooked } from "@/lib/engine/diff";

const saw = (findingId: string, step: string | null = "nuclei", identity: string | null = null): Sighting => ({ findingId, step, identity });
const scan = (id: string, sightings: Sighting[], done: string[] = ["httpx", "nuclei", "zap", "access", "verify"], identities: string[] = ["alice", "bob"]): ScanSeen => ({ id, sightings, done, identities });
const first = (pairs: Record<string, string>) => new Map(Object.entries(pairs));

describe("one scan compared with the scans before it", () => {
  it("a finding is new, still there, or not seen again", () => {
    const before = scan("s2", [saw("still"), saw("gone"), saw("still", "zap")]);
    const now = scan("s3", [saw("still"), saw("new"), saw("new", "zap")]);
    expect(compareScans(now, [before], first({ still: "s1", gone: "s2", new: "s3" }))).toEqual({ fresh: ["new"], still: ["still"], back: [], gone: ["gone"], notLooked: [] });
  });

  it("came back: a scan since looked for it and did not see it, and this one sees it", () => {
    const s1 = scan("s1", [saw("a"), saw("b", "zap")]);
    const s2 = scan("s2", [], ["nuclei"]);
    const now = scan("s3", [saw("a"), saw("b", "zap")]);
    // s2 ran nuclei to its end and not zap: it found `a` gone, and says nothing of `b`.
    expect(compareScans(now, [s2, s1], first({ a: "s1", b: "s1" }))).toEqual({ fresh: [], still: ["b"], back: ["a"], gone: [], notLooked: [] });
  });

  it("new is said only of what no scan saw before", () => {
    expect(compareScans(scan("s3", [saw("a")]), [scan("s2", [])], first({ a: "s3" })).fresh).toEqual(["a"]);
    // Its first scan is not among those followed (it did not finish, or is too old): nothing says it was gone, so it is still there.
    expect(compareScans(scan("s3", [saw("a")]), [scan("s2", [])], first({ a: "s0" }))).toEqual({ fresh: [], still: ["a"], back: [], gone: [], notLooked: [] });
    expect(compareScans(scan("s3", [saw("a")]), [scan("s2", [])], first({}))).toEqual({ fresh: [], still: ["a"], back: [], gone: [], notLooked: [] });
  });

  it("each finding once, in the same order every time, however many tools and people saw it", () => {
    const before = scan("s2", [saw("b"), saw("a"), saw("b", "zap"), saw("d"), saw("c"), saw("d", "zap")]);
    const now = scan("s3", [saw("b", "zap", "bob"), saw("a"), saw("b"), saw("a", "access", "alice")]);
    const result = compareScans(now, [before], first({ a: "s1", b: "s1", c: "s1", d: "s1" }));
    expect(result).toEqual({ fresh: [], still: ["a", "b"], back: [], gone: ["c", "d"], notLooked: [] });
  });

  it("scans that saw nothing differ in nothing, and with no scan before everything is new", () => {
    expect(compareScans(scan("s3", []), [scan("s2", [])], first({}))).toEqual({ fresh: [], still: [], back: [], gone: [], notLooked: [] });
    expect(compareScans(scan("s1", [saw("a")]), [], first({ a: "s1" }))).toEqual({ fresh: ["a"], still: [], back: [], gone: [], notLooked: [] });
  });
});

describe("a finding is followed back to the last scan that saw it", () => {
  // A long scan, then a short one that ran the first probe only, then a long one again.
  const long = (id: string, sightings: Sighting[]) => scan(id, sightings, ["httpx", "nuclei", "zap"]);
  const short = (id: string, sightings: Sighting[]) => scan(id, sightings, ["httpx"]);
  const s1 = long("s1", [saw("git", "nuclei"), saw("xss", "zap"), saw("banner", "httpx")]);
  const s2 = short("s2", [saw("banner", "httpx")]);
  const all = first({ git: "s1", xss: "s1", banner: "s1" });

  it("the short scan in between says nothing, and hides nothing from the scan after it", () => {
    expect(compareScans(s2, [s1], all).notLooked.map((one) => one.findingId)).toEqual(["git", "xss"]);
    // The long scan after it sees the script again and not the folder. Compared with the short scan alone, neither would be named.
    const s3 = long("s3", [saw("xss", "zap"), saw("banner", "httpx")]);
    expect(compareScans(s3, [s2, s1], all)).toEqual({ fresh: [], still: ["banner", "xss"], back: [], gone: ["git"], notLooked: [] });
  });

  it("what no scan has looked for since stays not looked for, scan after scan", () => {
    const s3 = short("s3", [saw("banner", "httpx")]);
    const result = compareScans(s3, [s2, s1], all);
    expect(result.notLooked).toEqual([
      { findingId: "git", why: "This scan did not look for it: its step nuclei did not run, or not to its end." },
      { findingId: "xss", why: "This scan did not look for it: its step zap did not run, or not to its end." },
    ]);
    expect(result.gone).toEqual([]);
  });

  it("a finding that an earlier scan found gone is named once, and not again while it stays gone", () => {
    const s3 = long("s3", [saw("banner", "httpx")]);
    expect(compareScans(s3, [s2, s1], all).gone).toEqual(["git", "xss"]);
    const s4 = long("s4", [saw("banner", "httpx")]);
    expect(compareScans(s4, [s3, s2, s1], all)).toEqual({ fresh: [], still: ["banner"], back: [], gone: [], notLooked: [] });
    // Nor by a short scan after that: it was found gone, and "not looked for" would say it may still be there.
    expect(compareScans(short("s5", [saw("banner", "httpx")]), [s4, s3, s2, s1], all).notLooked).toEqual([]);
  });

  it("and when it is seen again after that, it came back", () => {
    const s3 = long("s3", [saw("banner", "httpx")]);
    const s4 = long("s4", [saw("banner", "httpx"), saw("git", "nuclei")]);
    expect(compareScans(s4, [s3, s2, s1], all)).toEqual({ fresh: [], still: ["banner"], back: ["git"], gone: [], notLooked: [] });
    // Seen again after only a short scan in between: nothing had found it gone, so it is still there.
    expect(compareScans(long("s3", [saw("git", "nuclei"), saw("banner", "httpx")]), [s2, s1], all).back).toEqual([]);
  });

  it("the scan that found it gone need not be the one just before", () => {
    // Long, long without the folder, short, and then the folder is seen again: it came back, though the scan just before said nothing.
    const s3 = long("s3", [saw("banner", "httpx"), saw("xss", "zap")]);
    const s4 = short("s4", [saw("banner", "httpx")]);
    const s5 = long("s5", [saw("banner", "httpx"), saw("xss", "zap"), saw("git", "nuclei")]);
    expect(compareScans(s5, [s4, s3, s2, s1], all)).toEqual({ fresh: [], still: ["banner", "xss"], back: ["git"], gone: [], notLooked: [] });
    // And while it stays gone, a short scan after a short scan does not bring it up as not looked for.
    expect(compareScans(short("s5", [saw("banner", "httpx")]), [s4, s3, s2, s1], all).notLooked.map((one) => one.findingId)).toEqual(["xss"]);
  });

  it("what a scan looked for is judged by the last report, not by an older one", () => {
    // First reported by zap, then by nuclei too. A scan with nuclei and without zap did not look for what both reported last.
    const a = scan("a", [saw("f", "zap")], ["zap"]);
    const b = scan("b", [saw("f", "zap"), saw("f", "nuclei")], ["zap", "nuclei"]);
    const c = scan("c", [], ["nuclei"]);
    expect(compareScans(c, [b, a], first({ f: "a" })).notLooked.map((one) => one.findingId)).toEqual(["f"]);
    // Last reported by nuclei alone: the same scan did look.
    const b2 = scan("b", [saw("f", "nuclei")], ["zap", "nuclei"]);
    expect(compareScans(c, [b2, a], first({ f: "a" })).gone).toEqual(["f"]);
  });
});

describe("not seen again is said only when the scan looked", () => {
  const now = (done: string[], identities: string[] = ["alice", "bob"]) => ({ done, identities });

  it("the step that reported it ran to its end again", () => {
    expect(whyNotLooked([saw("f", "nuclei")], now(["nuclei"]))).toBeNull();
    expect(whyNotLooked([saw("f", "nuclei"), saw("f", "zap")], now(["zap", "nuclei", "httpx"]))).toBeNull();
  });

  it("a step that did not run, or did not end, says nothing", () => {
    expect(whyNotLooked([saw("f", "zap")], now(["nuclei"]))).toBe("This scan did not look for it: its step zap did not run, or not to its end.");
    // One of two is not enough: the other tool may be the only one that can see it.
    expect(whyNotLooked([saw("f", "nuclei"), saw("f", "zap")], now(["nuclei"]))).toBe("This scan did not look for it: its step zap did not run, or not to its end.");
    expect(whyNotLooked([saw("f", "zap"), saw("f", "nuclei"), saw("f", "access"), saw("f", "zap")], now([]))).toBe("This scan did not look for it: its steps access, nuclei and zap did not run, or not to their end.");
    expect(whyNotLooked([saw("f", "zap"), saw("f", "nuclei")], now([]))).toBe("This scan did not look for it: its steps nuclei and zap did not run, or not to their end.");
  });

  it("a finding that somebody saw signed in is looked for only when the scan signs in as them", () => {
    expect(whyNotLooked([saw("f", "access", "bob")], now(["access"], ["bob"]))).toBeNull();
    expect(whyNotLooked([saw("f", "access", "bob")], now(["access"], ["alice"]))).toBe("This scan did not look for it: it did not sign in as bob.");
    expect(whyNotLooked([saw("f", "access", "bob"), saw("f", "access", "alice"), saw("f", "access", "bob")], now(["access"], []))).toBe("This scan did not look for it: it did not sign in as alice and bob.");
    // Seen by a visitor too: the people who also saw it still have to be there, since what each saw was reported.
    expect(whyNotLooked([saw("f", "access", null), saw("f", "access", "bob")], now(["access"], []))).toBe("This scan did not look for it: it did not sign in as bob.");
    expect(whyNotLooked([saw("f", "access", null)], now(["access"], []))).toBeNull();
  });

  describe("where it is known who each step ran as, a finding is judged by the step of its reader", () => {
    const step = (tool: string, identity: string | null = null, done = true): StepRan => ({ tool, identity, done });
    const signedIn = [step("sign-in", "alice"), step("sign-in", "bob")];
    const withSteps = (ran: StepRan[], identities: string[] = ["alice", "bob"]) => ({ done: [...new Set(ran.filter((one) => one.done).map((one) => one.tool))], identities, ran });

    it("ZAP as a visitor that finished says nothing of what ZAP as alice saw", () => {
      const ran = [...signedIn, step("zap"), step("zap", "alice", false), step("zap", "bob")];
      expect(whyNotLooked([saw("f", "zap", "alice")], withSteps(ran))).toBe("This scan did not look for it: its step zap as alice did not run, or not to its end.");
      expect(whyNotLooked([saw("f", "zap", "bob")], withSteps(ran))).toBeNull();
      expect(whyNotLooked([saw("f", "zap")], withSteps(ran))).toBeNull();
      // By the name of the tool alone, the scan would have been said to have looked.
      expect(whyNotLooked([saw("f", "zap", "alice")], { done: ["zap"], identities: ["alice", "bob"] })).toBeNull();
    });

    it("and ZAP as alice that finished says nothing of what a visitor's ZAP saw", () => {
      const ran = [...signedIn, step("zap", null, false), step("zap", "alice")];
      expect(whyNotLooked([saw("f", "zap")], withSteps(ran))).toBe("This scan did not look for it: its step zap did not run, or not to its end.");
      expect(whyNotLooked([saw("f", "zap", "alice")], withSteps(ran))).toBeNull();
    });

    it("a sign-in that did not work is said, once, and not the steps behind it too", () => {
      const ran = [step("sign-in", "alice", false), step("sign-in", "bob"), step("zap"), step("zap", "alice", false), step("zap", "bob"), step("access"), step("session", "alice", false), step("session", "bob")];
      expect(whyNotLooked([saw("f", "zap", "alice")], withSteps(ran))).toBe("This scan did not look for it: it did not sign in as alice.");
      // The access step ran to its end, for everybody. It did not have alice.
      expect(whyNotLooked([saw("f", "access", "alice")], withSteps(ran))).toBe("This scan did not look for it: it did not sign in as alice.");
      expect(whyNotLooked([saw("f", "access", "bob")], withSteps(ran))).toBeNull();
      expect(whyNotLooked([saw("f", "session", "alice"), saw("f", "nuclei")], withSteps(ran))).toBe("This scan did not look for it: its step nuclei did not run, or not to its end, and it did not sign in as alice.");
    });

    it("a step for everybody is judged by that one step", () => {
      expect(whyNotLooked([saw("f", "access", "alice"), saw("f", "headers", "bob")], withSteps([...signedIn, step("access"), step("headers")]))).toBeNull();
      expect(whyNotLooked([saw("f", "access", "alice")], withSteps([...signedIn, step("access", null, false)]))).toBe("This scan did not look for it: its step access did not run, or not to its end.");
      expect(whyNotLooked([saw("f", "access", "alice")], withSteps([...signedIn]))).toBe("This scan did not look for it: its step access did not run, or not to its end.");
    });

    it("the steps of a scan stored before the reader was kept are judged by the tool, as before", () => {
      const old = [step("sign-in"), step("sign-in"), step("zap"), step("zap", null, false), step("session", null, false), step("session")];
      expect(whyNotLooked([saw("f", "zap", "alice")], withSteps(old))).toBeNull();
      expect(whyNotLooked([saw("f", "session", "bob")], withSteps(old))).toBeNull();
      expect(whyNotLooked([saw("f", "nuclei", "bob")], withSteps(old))).toBe("This scan did not look for it: its step nuclei did not run, or not to its end.");
    });

    it("the attack paths ask the same of each later run", () => {
      const ran = [step("sign-in", "alice", false), step("sign-in", "bob"), step("access"), step("zap"), step("zap", "bob", false)];
      expect(ranAs(ran, "access", "bob")).toBe(true);
      expect(ranAs(ran, "access", "alice")).toBe(false);
      expect(ranAs(ran, "zap", null)).toBe(true);
      expect(ranAs(ran, "zap", "bob")).toBe(false);
      expect(ranAs(ran, "nuclei", null)).toBe(false);
    });
  });

  it("both reasons are given together", () => {
    expect(whyNotLooked([saw("f", "access", "bob"), saw("f", "zap", null)], now(["access"], ["alice"]))).toBe("This scan did not look for it: its step zap did not run, or not to its end, and it did not sign in as bob.");
  });

  it("the second look alone is no report: it tests only what the scanners of its own scan said", () => {
    expect(SECOND_LOOK).toBe("verify");
    expect(whyNotLooked([saw("f", "zap"), saw("f", "verify")], now(["verify"]))).toBe("This scan did not look for it: its step zap did not run, or not to its end.");
    expect(whyNotLooked([saw("f", "zap"), saw("f", "verify")], now(["zap"]))).toBeNull();
    expect(whyNotLooked([saw("f", "verify")], now(["verify", "zap"]))).toBe("Which step reported it before is not known any more, so nothing says that this scan looked for it.");
  });

  it("when the step of a report is not known any more, nothing is claimed", () => {
    expect(whyNotLooked([saw("f", null)], now(["nuclei", "zap"]))).toBe("Which step reported it before is not known any more, so nothing says that this scan looked for it.");
    expect(whyNotLooked([saw("f", "nuclei"), saw("f", null)], now(["nuclei"]))).toBe("Which step reported it before is not known any more, so nothing says that this scan looked for it.");
    expect(whyNotLooked([], now(["nuclei"]))).toBe("Which step reported it before is not known any more, so nothing says that this scan looked for it.");
  });

  it("a shorter scan makes nothing look fixed", () => {
    // The scan before was Deep and signed in. This one ran the first probe and nuclei only, as a visitor.
    const before = scan("s2", [saw("xss", "zap"), saw("idor", "access", "bob"), saw("git", "nuclei"), saw("banner", "httpx"), saw("xss", "verify")]);
    const short = scan("s3", [saw("banner", "httpx")], ["httpx", "nuclei"], []);
    expect(compareScans(short, [before], first({ xss: "s1", idor: "s1", git: "s1", banner: "s1" }))).toEqual({
      fresh: [],
      still: ["banner"],
      back: [],
      gone: ["git"],
      notLooked: [
        { findingId: "idor", why: "This scan did not look for it: its step access did not run, or not to its end, and it did not sign in as bob." },
        { findingId: "xss", why: "This scan did not look for it: its step zap did not run, or not to its end." },
      ],
    });
  });
});

describe("the comparison as a sentence", () => {
  it("says every count that a reader has to know, and leaves out the two that are nothing", () => {
    expect(sayCompared({ fresh: 3, back: 0, still: 12, gone: 2, notLooked: 0 })).toBe("3 new findings, 12 still there, 2 not seen again");
    expect(sayCompared({ fresh: 1, back: 1, still: 0, gone: 0, notLooked: 4 })).toBe("1 new finding, 1 that came back, 0 still there, 0 not seen again, 4 that this scan did not look for");
    expect(sayCompared({ fresh: 0, back: 2, still: 1, gone: 1, notLooked: 1 })).toBe("0 new findings, 2 that came back, 1 still there, 1 not seen again, 1 that this scan did not look for");
  });
});

describe("what the Dashboard asks a person to look at", () => {
  it("says nothing when nothing at High or above is new or back", () => {
    expect(sayNeedsALook("Quay", { fresh: 0, back: 0 })).toEqual([]);
  });
  it("names new findings and ones that came back, each in its own sentence", () => {
    expect(sayNeedsALook("Quay", { fresh: 1, back: 0 })).toEqual(["The last scan of Quay found 1 new finding at High or above."]);
    expect(sayNeedsALook("Quay", { fresh: 0, back: 1 })).toEqual(["In the last scan of Quay, 1 finding at High or above came back."]);
    expect(sayNeedsALook("Quay", { fresh: 3, back: 2 })).toEqual(["The last scan of Quay found 3 new findings at High or above.", "In the last scan of Quay, 2 findings at High or above came back."]);
  });
});

describe("the place of a finding, and where a step asked", () => {
  const ask = (path: string | undefined, decision: "allow" | "deny" = "allow", host = "Shop.test", port = 8080) => ({ host, port, decision, ...(path === undefined ? {} : { path }) });

  it("an address is read as host, port and path, without the query", () => {
    expect(placeOf("http://Shop.test:8080/a/b?x=1#top")).toBe("shop.test:8080/a/b");
    expect(placeOf("http://shop.test")).toBe("shop.test:80/");
    expect(placeOf("https://shop.test/a")).toBe("shop.test:443/a");
    expect(placeOf("https://shop.test:8443")).toBe("shop.test:8443/");
    expect(placeOf("/a/b")).toBeNull();
    expect(placeOf("ftp://shop.test/a")).toBeNull();
    expect(placeOf("composer.lock")).toBeNull();
  });

  it("a request that was let through is read the same way as the address of a finding", () => {
    expect(placeAsked(ask("/a/b?x=1"))).toBe("shop.test:8080/a/b");
    expect(placeAsked(ask("/a/b?x=1"))).toBe(placeOf("http://shop.test:8080/a/b"));
    expect(placeAsked(ask("/a/../b"))).toBe(placeOf("http://shop.test:8080/b"));
    expect(placeAsked(ask("/a b"))).toBe(placeOf("http://shop.test:8080/a b"));
    expect(placeAsked(ask("//other.test/a"))).toBe("shop.test:8080//other.test/a");
    expect(placeAsked(ask("http://shop.test:8080/a?x=1"))).toBe("shop.test:8080/a");
  });

  it("a refused request, and one without a path, asked nowhere", () => {
    expect(placeAsked(ask("/a", "deny"))).toBeNull();
    expect(placeAsked(ask(undefined))).toBeNull();
    expect(placeAsked(ask("a"))).toBeNull();
    expect(placeAsked(ask("*"))).toBeNull();
  });

  it("the places of a step: once each, in order, and none when there are more than are kept", () => {
    expect(placesAsked([ask("/b"), ask("/a?x=1"), ask("/a?x=2"), ask("/c", "deny"), ask(undefined)])).toEqual(["shop.test:8080/a", "shop.test:8080/b"]);
    expect(placesAsked([])).toEqual([]);
    const many = Array.from({ length: MOST_PLACES }, (_, index) => ask(`/p${index}`));
    expect(placesAsked(many)).toHaveLength(MOST_PLACES);
    expect(placesAsked([...many, ask("/p0")])).toHaveLength(MOST_PLACES);
    expect(placesAsked([...many, ask("/one-more")])).toBeNull();
  });
});

describe("a step that ran to its end without asking at the place did not look", () => {
  const PLACE = "shop.test:80/robots.txt";
  const asked = (pairs: Record<string, string[]>) => new Map(Object.entries(pairs).map(([step, places]) => [step, new Set(places)]));
  // The crawl of each scan is known, and reached only the front page, unless a case says otherwise.
  const withAsked = (one: ScanSeen, pairs: Record<string, string[]>): ScanSeen => ({ ...one, asked: asked({ httpx: ["shop.test:80/"], katana: ["shop.test:80/"], ...pairs }) });
  const then = asked({ zap: [PLACE, "shop.test:80/"] });

  it("asked there then, and nowhere there now: it did not look", () => {
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { zap: ["shop.test:80/"] }), { place: PLACE, then })).toBe("This scan did not look for it: its step zap asked for nothing at shop.test:80/robots.txt, which the crawl did not reach either.");
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { zap: [] }), { place: PLACE, then })).toBe("This scan did not look for it: its step zap asked for nothing at shop.test:80/robots.txt, which the crawl did not reach either.");
  });

  it("asked there then and now: it looked", () => {
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { zap: [PLACE] }), { place: PLACE, then })).toBeNull();
  });

  it("nothing is concluded from the place when it is not known of both scans what the step asked", () => {
    // Not known of this scan.
    expect(whyNotLooked([saw("f", "zap")], scan("s2", []), { place: PLACE, then })).toBeNull();
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { nuclei: [] }), { place: PLACE, then })).toBeNull();
    // Not known of the scan that saw it.
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { zap: [] }), { place: PLACE, then: undefined })).toBeNull();
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { zap: [] }), { place: PLACE, then: asked({ nuclei: [PLACE] }) })).toBeNull();
    // No place at all: a package, a file of the source.
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { zap: [] }))).toBeNull();
  });

  it("nothing is concluded when the step did not ask at that place then either", () => {
    // The place of a finding is not always an address that was asked for, as with a route written with a name in it.
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { zap: [] }), { place: "shop.test:80/items/{id}", then })).toBeNull();
  });

  it("a place the crawl reached was looked at: the step was handed its answer and chose not to ask", () => {
    // The page now asks for a sign-in. The crawl got the refusal, and the check did not ask again.
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { zap: [], katana: [PLACE] }), { place: PLACE, then })).toBeNull();
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { zap: [], httpx: [PLACE] }), { place: PLACE, then })).toBeNull();
    // Another step that is no part of the crawl asking there says nothing of what zap was handed.
    expect(whyNotLooked([saw("f", "zap")], withAsked(scan("s2", []), { zap: [], nuclei: [PLACE] }), { place: PLACE, then })).not.toBeNull();
  });

  it("nothing is concluded when it is not known where the crawl of this scan asked", () => {
    const bare = (pairs: Record<string, string[]>): ScanSeen => ({ ...scan("s2", [], ["httpx", "katana", "zap"]), asked: asked(pairs) });
    expect(whyNotLooked([saw("f", "zap")], bare({ zap: [] }), { place: PLACE, then })).toBeNull();
    expect(whyNotLooked([saw("f", "zap")], bare({ zap: [], httpx: [] }), { place: PLACE, then })).toBeNull();
    expect(whyNotLooked([saw("f", "zap")], bare({ zap: [], httpx: [], katana: [] }), { place: PLACE, then })).not.toBeNull();
    // A step of the crawl that did not run reached nothing, and that is known.
    expect(whyNotLooked([saw("f", "zap")], { ...scan("s2", [], ["httpx", "zap"]), asked: asked({ zap: [], httpx: [] }) }, { place: PLACE, then })).not.toBeNull();
  });

  it("each step by itself, and said with the other reasons", () => {
    const both = asked({ zap: [PLACE], exposure: [PLACE], access: [PLACE], nuclei: [PLACE] });
    expect(whyNotLooked([saw("f", "zap"), saw("f", "exposure")], withAsked(scan("s2", [], ["httpx", "zap", "exposure"]), { zap: [PLACE], exposure: [] }), { place: PLACE, then: both })).toBe(
      "This scan did not look for it: its step exposure asked for nothing at shop.test:80/robots.txt, which the crawl did not reach either.",
    );
    expect(whyNotLooked([saw("f", "zap"), saw("f", "exposure")], withAsked(scan("s2", [], ["httpx", "zap", "exposure"]), { zap: [], exposure: [] }), { place: PLACE, then: both })).toBe(
      "This scan did not look for it: its steps exposure and zap asked for nothing at shop.test:80/robots.txt, which the crawl did not reach either.",
    );
    // A step that did not run is named once, as not run.
    expect(whyNotLooked([saw("f", "zap"), saw("f", "exposure")], withAsked(scan("s2", [], ["httpx", "exposure"]), { zap: [], exposure: [] }), { place: PLACE, then: both })).toBe(
      "This scan did not look for it: its step zap did not run, or not to its end, and its step exposure asked for nothing at shop.test:80/robots.txt, which the crawl did not reach either.",
    );
    expect(whyNotLooked([saw("f", "access", "bob")], withAsked(scan("s2", [], ["access"], ["alice"]), { access: [] }), { place: PLACE, then: both })).toBe(
      "This scan did not look for it: its step access asked for nothing at shop.test:80/robots.txt, which the crawl did not reach either, and it did not sign in as bob.",
    );
  });

  it("a step with a list of its own looked only where it asked itself, whatever the crawl reached", () => {
    const both = asked({ zap: [PLACE], nuclei: [PLACE] });
    // nuclei goes by its templates. That the crawl was at the place says nothing of what nuclei asked.
    expect(whyNotLooked([saw("f", "nuclei")], withAsked(scan("s2", []), { nuclei: [], katana: [PLACE] }), { place: PLACE, then: both })).toBe("This scan did not look for it: its step nuclei asked for nothing at shop.test:80/robots.txt.");
    expect(whyNotLooked([saw("f", "nuclei")], withAsked(scan("s2", []), { nuclei: [] }), { place: PLACE, then: both })).toBe("This scan did not look for it: its step nuclei asked for nothing at shop.test:80/robots.txt.");
    expect(whyNotLooked([saw("f", "nuclei")], withAsked(scan("s2", []), { nuclei: [PLACE] }), { place: PLACE, then: both })).toBeNull();
    // It does not wait for the crawl to be known.
    expect(whyNotLooked([saw("f", "nuclei")], { ...scan("s2", [], ["httpx", "katana", "nuclei"]), asked: asked({ nuclei: [] }) }, { place: PLACE, then: both })).toBe("This scan did not look for it: its step nuclei asked for nothing at shop.test:80/robots.txt.");
    // A step that nobody named as working from the crawl is read the strict way.
    expect(whyNotLooked([saw("f", "new-step")], withAsked(scan("s2", [], ["httpx", "new-step"]), { "new-step": [], katana: [PLACE] }), { place: PLACE, then: asked({ "new-step": [PLACE] }) })).not.toBeNull();
    // Two such steps are said together.
    expect(whyNotLooked([saw("f", "nuclei"), saw("f", "testssl")], withAsked(scan("s2", [], ["httpx", "nuclei", "testssl"]), { nuclei: [], testssl: [] }), { place: PLACE, then: asked({ nuclei: [PLACE], testssl: [PLACE] }) })).toBe(
      "This scan did not look for it: its steps nuclei and testssl asked for nothing at shop.test:80/robots.txt.",
    );
    // Both kinds together, each with its own words.
    expect(whyNotLooked([saw("f", "nuclei"), saw("f", "zap")], withAsked(scan("s2", []), { nuclei: [], zap: [] }), { place: PLACE, then: both })).toBe(
      "This scan did not look for it: its step zap asked for nothing at shop.test:80/robots.txt, which the crawl did not reach either, and its step nuclei asked for nothing at shop.test:80/robots.txt.",
    );
    // The crawl reached it: zap looked, nuclei did not.
    expect(whyNotLooked([saw("f", "nuclei"), saw("f", "zap")], withAsked(scan("s2", []), { nuclei: [], zap: [], katana: [PLACE] }), { place: PLACE, then: both })).toBe("This scan did not look for it: its step nuclei asked for nothing at shop.test:80/robots.txt.");
  });

  it("the steps named as working from the crawl are the ones whose code reads what the crawl reached", async () => {
    const { readdirSync, readFileSync } = await import("node:fs");
    // The file of a step, and the name of the step where the two differ.
    const NAMES: Record<string, string> = { secrets: "gitleaks-scripts", payment: "payment-pages" };
    const reads = readdirSync("lib/scan/tools")
      .filter((file) => /state\.(siteMap|reached)\b/.test(readFileSync(`lib/scan/tools/${file}`, "utf8")))
      .map((file) => file.replace(/\.ts$/, ""))
      // The crawl itself, the sign-in that crawls as a person, and the reading of roles, which is a part of other steps and no step.
      // And the verification stage: it works from the findings of the scan and asks only where one is. It takes
      // from the crawl nothing but the value a parameter was seen with, so a place the crawl reached is not a
      // place it looked at, and the stricter rule has to hold for it.
      // And the check of what the source rules report: it asks at the addresses of the source, and takes from the
      // crawl only an address of a record that it would otherwise have to guess.
      .filter((name) => !["httpx", "katana", "identity", "roles", "verify", "route-visitor"].includes(name))
      .map((name) => NAMES[name] ?? name)
      .sort();
    expect([...HANDED_THE_CRAWL].sort()).toEqual(reads);
    expect(HANDED_THE_CRAWL).not.toContain("nuclei");
    expect(HANDED_THE_CRAWL).not.toContain("verify");
    for (const step of CRAWL) expect(HANDED_THE_CRAWL).not.toContain(step);
  });

  it("in a comparison: not looked for, not gone, and a later scan that asks there is the first that looked", () => {
    const s1 = withAsked(scan("s1", [saw("f", "zap")]), { zap: [PLACE] });
    const s2 = withAsked(scan("s2", []), { zap: [] });
    const places = new Map([["f", PLACE]]);
    expect(compareScans(s2, [s1], first({ f: "s1" }), places)).toEqual({ fresh: [], still: [], back: [], gone: [], notLooked: [{ findingId: "f", why: "This scan did not look for it: its step zap asked for nothing at shop.test:80/robots.txt, which the crawl did not reach either." }] });
    // Without the places it would be called gone.
    expect(compareScans(s2, [s1], first({ f: "s1" })).gone).toEqual(["f"]);
    // s3 asks there and does not see it: it is the first that looked, s2 was not.
    const s3 = withAsked(scan("s3", []), { zap: [PLACE] });
    expect(compareScans(s3, [s2, s1], first({ f: "s1" }), places).gone).toEqual(["f"]);
    // And when s3 sees it, it is still there, not back: no scan found it gone.
    const s3saw = withAsked(scan("s3", [saw("f", "zap")]), { zap: [PLACE] });
    expect(compareScans(s3saw, [s2, s1], first({ f: "s1" }), places)).toEqual({ fresh: [], still: ["f"], back: [], gone: [], notLooked: [] });
  });
});
