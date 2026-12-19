import { describe, expect, it } from "vitest";
import { compareScans, sayCompared, sayNeedsALook, type ScanSeen, SECOND_LOOK, type Sighting, whyNotLooked } from "@/lib/engine/diff";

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
