import { describe, expect, it } from "vitest";
import { comparePlans, stepsFor } from "@/lib/scan/plan";
import { readClaim, startedLater } from "@/lib/scan/worker-lease";

const EARLY = new Date("2026-12-16T08:00:00Z");
const LATE = new Date("2026-12-16T09:00:00Z");

describe("a scan and the worker that takes it", () => {
  const own = stepsFor("standard", { identities: [{ id: "a", label: "carol", role: "user" }] });

  it("runs a scan with the worker's own plan, whenever it was queued", () => {
    expect(comparePlans(own, own, { queued: EARLY, workerStarted: LATE })).toBe("same");
    expect(comparePlans(own, own, { queued: LATE, workerStarted: EARLY })).toBe("same");
  });

  it("plans a scan again that waited through an update", () => {
    expect(comparePlans(own.filter((s) => s.tool !== "headers"), own, { queued: EARLY, workerStarted: LATE })).toBe("replan");
  });

  it("leaves a scan alone that a newer version queued: a step more, less, or in another place", () => {
    const at = { queued: LATE, workerStarted: EARLY };
    expect(comparePlans([...own, { tool: "later" }], own, at)).toBe("outdated");
    expect(comparePlans(own.slice(0, -1), own, at)).toBe("outdated");
    expect(comparePlans([...own].reverse(), own, at)).toBe("outdated");
    expect(comparePlans([], own, at)).toBe("outdated");
  });
});

describe("which worker was started last", () => {
  it("goes by the time, then by the id, and both sides agree", () => {
    const a = { id: "a", at: 10 };
    const b = { id: "b", at: 11 };
    const tie = { id: "c", at: 11 };
    expect([startedLater(b, a), startedLater(a, b)]).toEqual([true, false]);
    expect([startedLater(tie, b), startedLater(b, tie)]).toEqual([true, false]);
    expect(startedLater(a, a)).toBe(false);
  });

  it("ignores a message that is not a claim", () => {
    expect(readClaim('{"id":"a","at":10.5}')).toEqual({ id: "a", at: 10.5 });
    for (const bad of [undefined, "", "null", "{}", '{"id":"a"}', '{"id":1,"at":1}', '{"id":"a","at":"1"}', "not json"]) expect(readClaim(bad)).toBeNull();
  });
});
