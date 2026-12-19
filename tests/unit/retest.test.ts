import { describe, expect, it } from "vitest";
import type { ScanSeen, Sighting } from "@/lib/engine/diff";
import { planRetest, RETESTED_ALONE, retestOutcome, retestSeed } from "@/lib/engine/retest";
import { imagesFor, planFor, stepsFor, TOOLS } from "@/lib/scan/plan";

const saw = (step: string | null, identity: string | null = null): Sighting => ({ findingId: "f", step, identity });
const PLANNED = ["egress-proxy", "httpx", "katana", "exposure", "headers", "config", "gitleaks-scripts", "zap", "nuclei", "verify"];

describe("which steps a retest runs", () => {
  it("the steps that reported the finding, each once, in the same order every time", () => {
    expect(planRetest([saw("config")], PLANNED)).toEqual({ ok: true, steps: ["config"] });
    expect(planRetest([saw("headers"), saw("config"), saw("headers")], PLANNED)).toEqual({ ok: true, steps: ["config", "headers"] });
  });

  it("the second look is no step that finds: it is left out, and alone it is not enough", () => {
    expect(planRetest([saw("config"), saw("verify")], PLANNED)).toEqual({ ok: true, steps: ["config"] });
    expect(planRetest([saw("verify")], PLANNED)).toEqual({ ok: false, why: "Which step reported this finding is not known any more, so nothing can be run again for it. A scan of the target looks for it." });
  });

  it("nothing is run when it is not known what reported the finding", () => {
    expect(planRetest([], PLANNED).ok).toBe(false);
    expect(planRetest([saw("config"), saw(null)], PLANNED)).toEqual({ ok: false, why: "Which step reported this finding is not known any more, so nothing can be run again for it. A scan of the target looks for it." });
  });

  it("a finding that was seen signed in is not retested: a retest asks as a visitor", () => {
    expect(planRetest([saw("headers", "bob"), saw("headers", "alice"), saw("headers")], PLANNED)).toEqual({ ok: false, why: "This finding was seen signed in as alice and bob. A retest asks as a visitor only. A scan of the target looks for it." });
  });

  it("all the steps that reported it, or none: a step that cannot run alone stops the retest", () => {
    expect(planRetest([saw("config"), saw("nuclei")], PLANNED)).toEqual({ ok: false, why: "The step nuclei reported this finding, and it cannot be run alone yet. A scan of the target looks for it." });
    expect(planRetest([saw("zap"), saw("nuclei")], PLANNED)).toEqual({ ok: false, why: "The steps nuclei and zap reported this finding, and they cannot be run alone yet. A scan of the target looks for it." });
    expect(planRetest([saw("new-step")], PLANNED).ok).toBe(false);
  });

  it("a step that the profile of the target no longer runs stops the retest", () => {
    expect(planRetest([saw("config")], ["egress-proxy", "httpx", "katana", "headers"])).toEqual({ ok: false, why: "The profile of the target no longer runs the step config, which reported this finding." });
    expect(planRetest([saw("config"), saw("exposure")], ["httpx"])).toEqual({ ok: false, why: "The profile of the target no longer runs the steps config and exposure, which reported this finding." });
  });

  it("every step that is run alone is a real step that reads only and is no heavy scanner", () => {
    const standard = stepsFor("standard").map((step) => step.tool);
    for (const step of RETESTED_ALONE) expect(standard).toContain(step);
    for (const heavy of ["zap", "nuclei", "schemathesis", "oob", "access", "session", "writes", "recovery", "change-templates", "verify", "sign-in"]) expect(RETESTED_ALONE).not.toContain(heavy);
    for (const tool of TOOLS.filter((one) => one.intrusive)) expect(RETESTED_ALONE).not.toContain(tool.tool);
  });
});

describe("the plan of a retest", () => {
  const retest = (steps: string[]) => ({ retest: { findingId: "f", steps } });

  it("is the crawl as a visitor and the named steps, in the order of a scan, and nothing else", () => {
    expect(planFor("standard", retest(["config"])).map((step) => step.tool)).toEqual(["httpx", "katana", "config"]);
    expect(planFor("deep", retest(["headers", "exposure"])).map((step) => step.tool)).toEqual(["httpx", "katana", "exposure", "headers"]);
    expect(stepsFor("standard", retest(["config"])).map((step) => step.tool)).toEqual(["egress-proxy", "httpx", "katana", "config"]);
  });

  it("needs and records the images of its own steps only", () => {
    const keys = (config: Parameters<typeof imagesFor>[1]) => imagesFor("standard", config).map((image) => image.key).sort();
    expect(keys(retest(["config"]))).toEqual(["egressProxy", "httpx", "katana"]);
    expect(keys(retest(["gitleaks-scripts"]))).toEqual(["egressProxy", "gitleaks", "httpx", "katana"]);
    expect(keys({}).length).toBeGreaterThan(4);
    expect(keys({})).toContain("zap");
  });

  it("signs in as nobody and writes nothing, whatever else the configuration says", () => {
    const identities = [{ id: "i1", label: "alice", role: "user" }];
    const plan = planFor("deep", { ...retest(["headers"]), identities, writeRecipes: [{}] as never, recovery: {} as never, changeTemplates: [{}] as never });
    expect(plan.map((step) => step.tool)).toEqual(["httpx", "katana", "headers"]);
    expect(plan.every((step) => step.identity === undefined)).toBe(true);
  });

  it("a step that the profile does not run is not run for a retest either", () => {
    expect(planFor("recon", retest(["config"])).map((step) => step.tool)).toEqual(["httpx", "katana"]);
  });
});

describe("where the crawl of a retest also starts", () => {
  it("at the address of the finding, when it is read with GET", () => {
    expect(retestSeed({ kind: "url", value: "http://shop.test/api/customers?page=2#top", method: "GET" })).toBe("http://shop.test/api/customers?page=2");
    expect(retestSeed({ kind: "url", value: "https://shop.test/a" })).toBe("https://shop.test/a");
    expect(retestSeed({ kind: "url", value: "http://shop.test/a", method: "get" })).toBe("http://shop.test/a");
  });

  it("nowhere else for a finding that is not at such an address", () => {
    expect(retestSeed({ kind: "url", value: "http://shop.test/a", method: "POST" })).toBeNull();
    expect(retestSeed({ kind: "url", value: "http://shop.test/a", method: "DELETE" })).toBeNull();
    expect(retestSeed({ kind: "url", value: "/a" })).toBeNull();
    expect(retestSeed({ kind: "url", value: "ftp://shop.test/a" })).toBeNull();
    expect(retestSeed({ kind: "file", value: "composer.lock" })).toBeNull();
    expect(retestSeed({ kind: "package", value: "laravel/framework" })).toBeNull();
    expect(retestSeed({ kind: "host", value: "shop.test", port: 443 })).toBeNull();
  });
});

describe("what a retest says", () => {
  const PLACE = "shop.test:80/assets/app.js.map";
  const asked = (pairs: Record<string, string[]>) => new Map(Object.entries(pairs).map(([step, places]) => [step, new Set(places)]));
  const run = (sightings: Sighting[], done: string[], pairs: Record<string, string[]> = {}): ScanSeen => ({ id: "r", sightings, done, identities: [], asked: asked(pairs) });
  const base = { findingId: "f", reported: [saw("config")], then: asked({ config: [PLACE] }), place: PLACE };
  const crawl = { httpx: ["shop.test:80/"], katana: ["shop.test:80/"] };

  it("running, while it is queued or runs", () => {
    for (const status of ["queued", "running"] as const) expect(retestOutcome({ ...base, status, retest: run([], []) })).toEqual({ result: "running", text: "The retest is running." });
  });

  it("seen again, also when the retest did not finish", () => {
    for (const status of ["done", "failed", "cancelled"] as const) expect(retestOutcome({ ...base, status, retest: run([saw("config")], ["httpx", "katana", "config"]) })).toEqual({ result: "seen", text: "Seen again: the finding is still there." });
    // Another finding of the same step is not this one.
    expect(retestOutcome({ ...base, status: "done", retest: run([{ findingId: "other", step: "config", identity: null }], ["httpx", "katana", "config"], { ...crawl, config: [PLACE] }) }).result).toBe("not-seen");
  });

  it("looked for and not seen: the step ran to its end and asked there", () => {
    expect(retestOutcome({ ...base, status: "done", retest: run([], ["httpx", "katana", "config"], { ...crawl, config: [PLACE] }) })).toEqual({ result: "not-seen", text: "Looked for and not seen. Whether it is fixed is for a person to say." });
  });

  it("not looked for: the step asked for nothing there, and the retest says nothing", () => {
    expect(retestOutcome({ ...base, status: "done", retest: run([], ["httpx", "katana", "config"], { ...crawl, config: [] }) })).toEqual({
      result: "not-looked",
      text: "The retest did not look for it: its step config asked for nothing at shop.test:80/assets/app.js.map, which the crawl did not reach either. It says nothing about the finding.",
    });
  });

  it("a retest that stopped before its step says nothing, and says why", () => {
    expect(retestOutcome({ ...base, status: "failed", retest: run([], ["httpx"], { httpx: [] }) })).toEqual({ result: "stopped", text: "The retest did not look for it: its step config did not run, or not to its end. The retest did not finish. It says nothing about the finding." });
    expect(retestOutcome({ ...base, status: "cancelled", retest: run([], []) }).text).toBe("The retest did not look for it: its step config did not run, or not to its end. The retest was cancelled. It says nothing about the finding.");
  });

  it("a retest that failed after its step had looked still says what the step found", () => {
    expect(retestOutcome({ ...base, status: "failed", retest: run([], ["httpx", "katana", "config"], { ...crawl, config: [PLACE] }) }).result).toBe("not-seen");
  });

  it("without a place, the step that ran to its end looked", () => {
    expect(retestOutcome({ ...base, place: null, status: "done", retest: run([], ["httpx", "katana", "config"], { ...crawl, config: [] }) }).result).toBe("not-seen");
  });

  it("nothing known of what reported it: the retest says nothing", () => {
    expect(retestOutcome({ ...base, reported: [], status: "done", retest: run([], ["httpx", "katana", "config"]) })).toEqual({ result: "not-looked", text: "Which step reported it before is not known any more, so nothing says that the retest looked for it. It says nothing about the finding." });
  });
});
