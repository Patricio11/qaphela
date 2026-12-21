import { describe, expect, it } from "vitest";
import type { ScanSeen, Sighting } from "@/lib/engine/diff";
import { CHANGES_THE_TARGET, COMPARES_PEOPLE, planRetest, READS_THE_SOURCE, RETESTED_ALONE, retestOutcome, retestSeed, RUNS_WITH, sayRetest } from "@/lib/engine/retest";
import { imagesFor, planFor, stepsFor, TOOLS } from "@/lib/scan/plan";

const saw = (step: string | null, identity: string | null = null): Sighting => ({ findingId: "f", step, identity });
const PLANNED = ["egress-proxy", "httpx", "katana", "exposure", "headers", "config", "gitleaks-scripts", "zap", "nuclei", "verify"];
/** A scan with two identities and a source folder. */
const FULL = stepsFor("standard", { identities: [{ id: "i1", label: "alice", role: "user" }, { id: "i2", label: "bob", role: "user" }] }).map((step) => step.tool);
const visitor = (steps: string[], more: { also?: string[]; signIn?: string[]; crawl?: boolean; changes?: string[] } = {}) => ({ ok: true, steps, also: [], signIn: [], crawl: true, changes: [], ...more });

describe("which steps a retest runs", () => {
  it("the steps that reported the finding, each once, in the same order every time", () => {
    expect(planRetest([saw("config")], PLANNED)).toEqual(visitor(["config"]));
    expect(planRetest([saw("headers"), saw("config"), saw("headers")], PLANNED)).toEqual(visitor(["config", "headers"]));
  });

  it("the second look is no step that finds: it is left out, and alone it is not enough", () => {
    expect(planRetest([saw("config"), saw("verify")], PLANNED)).toEqual(visitor(["config"]));
    expect(planRetest([saw("verify")], PLANNED)).toEqual({ ok: false, why: "Which step reported this finding is not known any more, so nothing can be run again for it. A scan of the target looks for it." });
  });

  it("nothing is run when it is not known what reported the finding", () => {
    expect(planRetest([], PLANNED).ok).toBe(false);
    expect(planRetest([saw("config"), saw(null)], PLANNED)).toEqual({ ok: false, why: "Which step reported this finding is not known any more, so nothing can be run again for it. A scan of the target looks for it." });
  });

  it("a finding that was seen signed in is retested signed in as the people who saw it, and as nobody else", () => {
    expect(planRetest([saw("headers", "bob"), saw("headers")], FULL, ["alice", "bob"])).toEqual(visitor(["headers"], { signIn: ["bob"] }));
    expect(planRetest([saw("zap", "bob"), saw("zap", "alice")], FULL, ["bob", "alice"])).toEqual(visitor(["zap"], { signIn: ["alice", "bob"] }));
    // Seen as a visitor only: nobody is signed in, though the target has identities.
    expect(planRetest([saw("zap")], FULL, ["alice", "bob"])).toEqual(visitor(["zap"]));
  });

  it("nothing is run when a scan no longer signs in as somebody who saw it", () => {
    expect(planRetest([saw("headers", "bob"), saw("headers", "alice")], FULL, ["alice"])).toEqual({ ok: false, why: "This finding was seen signed in as alice and bob, and a scan of the target no longer signs in as bob. Add the identity to the target again, or switch it on, to test it again." });
    expect(planRetest([saw("zap", "bob"), saw("zap", "alice")], PLANNED).ok).toBe(false);
  });

  it("the steps that compare people sign in as everybody, whoever saw the finding", () => {
    expect(planRetest([saw("access", "bob")], FULL, ["alice", "bob"])).toEqual(visitor(["access"], { signIn: ["alice", "bob"] }));
    // Seen signed out: the comparison still needs the others.
    expect(planRetest([saw("access")], FULL, ["bob", "alice"])).toEqual(visitor(["access"], { signIn: ["alice", "bob"] }));
    expect(planRetest([saw("access")], PLANNED)).toEqual({ ok: false, why: "The step access needs somebody to sign in as, and the target has no identity that is switched on." });
    for (const step of COMPARES_PEOPLE) expect([...RETESTED_ALONE, ...CHANGES_THE_TARGET]).toContain(step);
  });

  it("a step that works from what another leaves runs that one too", () => {
    expect(planRetest([saw("session", "alice")], FULL, ["alice", "bob"])).toEqual(visitor(["session"], { also: ["access"], signIn: ["alice", "bob"] }));
    expect(planRetest([saw("osv-scanner")], FULL)).toEqual(visitor(["osv-scanner"], { also: ["trivy"], crawl: false }));
    // Named once when it reported the finding itself.
    expect(planRetest([saw("osv-scanner"), saw("trivy")], FULL)).toEqual(visitor(["osv-scanner", "trivy"], { crawl: false }));
    for (const [step, needs] of Object.entries(RUNS_WITH)) for (const one of [step, ...needs]) expect(RETESTED_ALONE).toContain(one);
    expect(planRetest([saw("osv-scanner")], FULL.filter((step) => step !== "trivy"))).toEqual({ ok: false, why: "The profile of the target no longer runs the step trivy, which the step osv-scanner needs." });
  });

  it("only the source is read, and nothing is crawled, when every step of it reads the source", () => {
    expect(planRetest([saw("gitleaks")], FULL)).toEqual(visitor(["gitleaks"], { crawl: false }));
    expect(planRetest([saw("trivy")], FULL)).toEqual(visitor(["trivy"], { crawl: false }));
    expect(planRetest([saw("trivy"), saw("zap")], FULL)).toEqual(visitor(["trivy", "zap"]));
    for (const step of READS_THE_SOURCE) expect(FULL).toContain(step);
  });

  it("the scanners run alone too, and whole", () => {
    expect(planRetest([saw("zap"), saw("nuclei")], PLANNED)).toEqual(visitor(["nuclei", "zap"]));
    expect(planRetest([saw("httpx")], PLANNED)).toEqual(visitor(["httpx"]));
  });

  it("all the steps that reported it, or none: a step that cannot run alone stops the retest", () => {
    expect(planRetest([saw("config"), saw("sign-in")], PLANNED)).toEqual({ ok: false, why: "The step sign-in reported this finding, and it cannot be run alone yet. A scan of the target looks for it." });
    expect(planRetest([saw("new-step")], PLANNED).ok).toBe(false);
  });

  it("a step that changes the target is run again only while a scan of the target runs it, and the plan says that it changes", () => {
    const people = [{ id: "i1", label: "alice", role: "user" }, { id: "i2", label: "bob", role: "user" }];
    const recipe = { id: "r", name: "Notes" } as never;
    const template = { id: "t", path: "t.yaml" } as never;
    const set = stepsFor("standard", { identities: people, writeRecipes: [recipe], recovery: {} as never, changeTemplates: [template] }).map((step) => step.tool);
    // The write tests compare people, so everybody is signed in.
    expect(planRetest([saw("writes", "alice")], set, ["alice", "bob"])).toEqual(visitor(["writes"], { signIn: ["alice", "bob"], changes: ["writes"] }));
    expect(planRetest([saw("recovery")], set, ["alice", "bob"])).toEqual(visitor(["recovery"], { changes: ["recovery"] }));
    expect(planRetest([saw("change-templates"), saw("config")], set)).toEqual(visitor(["change-templates", "config"], { changes: ["change-templates"] }));
    expect(planRetest([saw("config")], set).ok && planRetest([saw("config")], set)).toMatchObject({ changes: [] });
    // Not disposable any more, or the recipe is gone: a scan does not plan the step, so a retest does not either.
    expect(planRetest([saw("writes", "alice")], FULL, ["alice", "bob"])).toEqual({ ok: false, why: "The step writes reported this finding, and a scan of the target no longer runs it: the target is not marked as disposable any more, or what the step works with was removed." });
    expect(planRetest([saw("writes", "alice"), saw("recovery")], FULL, ["alice", "bob"])).toEqual({ ok: false, why: "The steps recovery and writes reported this finding, and a scan of the target no longer runs them: the target is not marked as disposable any more, or what the steps work with was removed." });
    expect(planRetest([saw("writes")], set.filter((step) => step !== "sign-in"))).toEqual({ ok: false, why: "The step writes needs somebody to sign in as, and the target has no identity that is switched on." });

    // The plan of the run: only the step that is named is handed what it works with, whatever else the configuration holds.
    const all = { identities: people, writeRecipes: [recipe], recovery: {} as never, changeTemplates: [template] };
    const tools = (steps: string[], signIn: string[] = []) => planFor("standard", { ...all, retest: { findingId: "f", steps, signIn } }).map((step) => step.tool);
    expect(tools(["writes"], ["alice", "bob"])).toEqual(["httpx", "katana", "sign-in", "katana", "sign-in", "katana", "writes"]);
    expect(tools(["recovery"])).toEqual(["httpx", "katana", "recovery"]);
    expect(tools(["change-templates"])).toEqual(["httpx", "katana", "change-templates"]);
    expect(tools(["config"])).toEqual(["httpx", "katana", "config"]);
    expect(planFor("standard", { identities: people, retest: { findingId: "f", steps: ["writes"], signIn: ["alice", "bob"] } }).map((step) => step.tool)).not.toContain("writes");
    expect(imagesFor("standard", { retest: { findingId: "f", steps: ["change-templates"] } }).map((image) => image.key).sort()).toEqual(["egressProxy", "httpx", "katana", "nuclei"]);

    const said = (steps: Sighting[]) => {
      const plan = planRetest(steps, set, ["alice", "bob"]);
      return plan.ok ? sayRetest(plan, "standard") : [];
    };
    expect(said([saw("writes", "alice")])).toEqual([
      "It crawls the target, starting also from the address of this finding, signs in as alice and bob and crawls as each of them, and runs the step writes.",
      "The write tests make test records on the target, try to read, change and delete them as the others, and remove them at the end, as in a scan.",
      "It changes the target, so it asks for your approval first, as a scan does. The worker checks the containment again before anything is changed.",
    ]);
    expect(said([saw("recovery")]).slice(1)).toEqual(["The recovery check resets the password of the throwaway account, as in a scan.", "It changes the target, so it asks for your approval first, as a scan does. The worker checks the containment again before anything is changed."]);
    expect(said([saw("change-templates")])[1]).toContain("Qaphela does not undo that");
    expect(said([saw("config")]).join(" ")).not.toContain("approval");
  });

  it("a step that the profile of the target no longer runs stops the retest", () => {
    expect(planRetest([saw("config")], ["egress-proxy", "httpx", "katana", "headers"])).toEqual({ ok: false, why: "The profile of the target no longer runs the step config, which reported this finding." });
    expect(planRetest([saw("config"), saw("exposure")], ["httpx"])).toEqual({ ok: false, why: "The profile of the target no longer runs the steps config and exposure, which reported this finding." });
  });

  it("the payment checks are run again whole, signed in as everybody, and only with a yes", () => {
    const people = [{ id: "i1", label: "alice", role: "user" }, { id: "i2", label: "bob", role: "user" }];
    const paymentFlow = { owner: "i1", other: "i2" } as never;
    const set = stepsFor("standard", { identities: people, paymentFlow }).map((step) => step.tool);
    expect(set).toContain("payment-flow");
    // The findings of the payment checks name no identity. The step still needs the buyer and the second identity.
    const plan = planRetest([saw("payment-flow")], set, ["alice", "bob"]);
    expect(plan).toEqual(visitor(["payment-flow"], { signIn: ["alice", "bob"], changes: ["payment-flow"] }));
    expect(planRetest([saw("payment-flow")], set)).toEqual({ ok: false, why: "The step payment-flow needs somebody to sign in as, and the target has no identity that is switched on." });
    // The settings were removed, or the target is not disposable any more: a scan does not plan the step, so a retest does not either.
    expect(planRetest([saw("payment-flow")], FULL, ["alice", "bob"])).toEqual({ ok: false, why: "The step payment-flow reported this finding, and a scan of the target no longer runs it: the target is not marked as disposable any more, or what the step works with was removed." });

    // The plan of the run: the settings are handed on only to a retest that names the step.
    const all = { identities: people, paymentFlow, writeRecipes: [{ id: "r", name: "Notes" } as never] };
    const tools = (steps: string[], signIn: string[] = []) => planFor("standard", { ...all, retest: { findingId: "f", steps, signIn } }).map((step) => step.tool);
    expect(tools(["payment-flow"], ["alice", "bob"])).toEqual(["httpx", "katana", "sign-in", "katana", "sign-in", "katana", "payment-flow"]);
    expect(tools(["config"])).not.toContain("payment-flow");
    expect(tools(["writes"], ["alice", "bob"])).not.toContain("payment-flow");
    expect(planFor("standard", { identities: people, retest: { findingId: "f", steps: ["payment-flow"], signIn: ["alice", "bob"] } }).map((step) => step.tool)).not.toContain("payment-flow");

    const lines = plan.ok ? sayRetest(plan, "standard") : [];
    expect(lines.some((line) => line.startsWith("The payment checks run whole, as in a scan: an honest payment at the stand-in provider"))).toBe(true);
    expect(lines.at(-1)).toBe("It changes the target, so it asks for your approval first, as a scan does. The worker checks the containment again before anything is changed.");
  });

  it("every step that is run alone without a yes is a real step, and none of them changes the target", () => {
    const everywhere = [...FULL, ...stepsFor("deep").map((step) => step.tool)];
    for (const step of RETESTED_ALONE) expect(everywhere).toContain(step);
    for (const not of ["writes", "recovery", "change-templates", "verify", "sign-in", "katana", "syft"]) expect(RETESTED_ALONE).not.toContain(not);
    // The four that change the target, and no other: each is planned only from what a person confirmed for it.
    expect(CHANGES_THE_TARGET).toEqual(["change-templates", "payment-flow", "recovery", "writes"]);
    for (const step of CHANGES_THE_TARGET) expect(everywhere).not.toContain(step);
    // A step that sends crafted requests is run again only where a scan runs it: on Deep, which the owner chose for the target.
    for (const tool of TOOLS.filter((one) => one.intrusive)) expect(tool.profiles).toEqual(["deep"]);
  });

  it("the API test and the out-of-band probe run alone too, the probe only on a Deep target", () => {
    const retest = (steps: string[]) => ({ retest: { findingId: "f", steps } });
    const deep = stepsFor("deep").map((step) => step.tool);
    const standard = stepsFor("standard").map((step) => step.tool);
    expect(planRetest([saw("schemathesis")], standard)).toEqual(visitor(["schemathesis"]));
    expect(planRetest([saw("oob")], deep)).toEqual(visitor(["oob"]));
    expect(planRetest([saw("oob")], standard)).toEqual({ ok: false, why: "The profile of the target no longer runs the step oob, which reported this finding." });
    expect(planFor("deep", retest(["oob"])).map((step) => step.tool)).toEqual(["httpx", "katana", "oob"]);
    expect(planFor("standard", retest(["schemathesis"])).map((step) => step.tool)).toEqual(["httpx", "katana", "schemathesis"]);
    expect(imagesFor("deep", retest(["oob"])).map((image) => image.key).sort()).toEqual(["egressProxy", "httpx", "katana", "oob"]);
    const plan = planRetest([saw("oob"), saw("schemathesis")], deep);
    expect(plan.ok && sayRetest(plan, "deep")).toEqual([
      "It crawls the target, starting also from the address of this finding, and runs the steps oob and schemathesis.",
      "The API test looks for the specification of the API again and sends generated GET requests for up to a minute, as in a scan.",
      "The out-of-band probe asks the target to fetch an address of a listener on this machine, for every parameter that takes an address, as in a Deep scan.",
    ]);
  });
});

describe("what the page says a retest will do", () => {
  const plan = (reported: Sighting[], identities: string[] = []) => {
    const made = planRetest(reported, FULL, identities);
    if (!made.ok) throw new Error(made.why);
    return made;
  };

  it("as a visitor: the crawl and the steps", () => {
    expect(sayRetest(plan([saw("config")]), "standard")).toEqual(["It crawls the target, starting also from the address of this finding, and runs the step config."]);
    expect(sayRetest(plan([saw("zap"), saw("nuclei")]), "standard")).toEqual(["It crawls the target, starting also from the address of this finding, and runs the steps nuclei and zap."]);
  });

  it("signed in: who, and what the session test does to the accounts", () => {
    expect(sayRetest(plan([saw("headers", "bob")], ["alice", "bob"]), "standard")).toEqual(["It crawls the target, starting also from the address of this finding, signs in as bob and crawls as that account, and runs the step headers."]);
    expect(sayRetest(plan([saw("session", "bob")], ["alice", "bob"]), "standard")).toEqual([
      "It crawls the target, starting also from the address of this finding, signs in as alice and bob and crawls as each of them, and runs the step session.",
      "The step access runs too, because session works from what it leaves.",
      "The session test signs each account out and in again, as in a scan.",
    ]);
  });

  it("the source: nothing is sent", () => {
    expect(sayRetest(plan([saw("osv-scanner")]), "deep")).toEqual([
      "It reads the source folder of the project again and runs the step osv-scanner. Nothing is sent to the target, and the target does not have to answer.",
      "The step trivy runs too, because osv-scanner works from what it leaves.",
    ]);
  });

  it("on Deep it says that the scanners run as they do in a Deep scan", () => {
    const lines = sayRetest(plan([saw("zap"), saw("nuclei")]), "deep");
    expect(lines).toContain("On the Deep profile ZAP runs its active scan too, as in a scan: it sends crafted requests and can take a quarter of an hour or longer.");
    expect(lines).toContain("On the Deep profile nuclei runs every reviewed template, as in a scan.");
  });
});

describe("the plan of a retest", () => {
  const retest = (steps: string[], more: { also?: string[]; signIn?: string[] } = {}) => ({ retest: { findingId: "f", steps, ...more } });
  const PEOPLE = [{ id: "i1", label: "alice", role: "user" }, { id: "i2", label: "bob", role: "user" }];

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

  it("signed in: the sign-in and the crawl of each person it names, and each step as a scan orders it", () => {
    const tools = (config: Parameters<typeof planFor>[1]) => planFor("standard", config).map((step) => `${step.tool}${step.identity ? ` as ${step.identity.label}` : ""}`);
    expect(tools({ ...retest(["zap"], { signIn: ["bob"] }), identities: PEOPLE })).toEqual(["httpx", "katana", "sign-in as bob", "katana as bob", "zap as bob", "zap"]);
    expect(tools({ ...retest(["session"], { also: ["access"], signIn: ["alice", "bob"] }), identities: PEOPLE })).toEqual(["httpx", "katana", "sign-in as alice", "katana as alice", "sign-in as bob", "katana as bob", "access", "session as alice", "session as bob"]);
    expect(tools({ ...retest(["headers"], { signIn: ["alice"] }), identities: PEOPLE })).toEqual(["httpx", "katana", "sign-in as alice", "katana as alice", "headers"]);
  });

  it("only the source: no crawl, and the step it works from in front of it", () => {
    expect(stepsFor("standard", retest(["osv-scanner"], { also: ["trivy"] })).map((step) => step.tool)).toEqual(["egress-proxy", "trivy", "osv-scanner"]);
    expect(planFor("deep", retest(["gitleaks"])).map((step) => step.tool)).toEqual(["gitleaks"]);
    expect(imagesFor("standard", retest(["gitleaks"])).map((image) => image.key).sort()).toEqual(["egressProxy", "gitleaks"]);
    // With a step that asks the target, the crawl is there.
    expect(planFor("standard", retest(["trivy", "nuclei"])).map((step) => step.tool)).toEqual(["httpx", "katana", "trivy", "nuclei"]);
  });

  it("never writes, whatever else the configuration says, and signs in as nobody it does not name", () => {
    const withAll = planFor("deep", { ...retest(["session"], { also: ["access"], signIn: ["alice"] }), identities: PEOPLE, writeRecipes: [{}] as never, recovery: {} as never, changeTemplates: [{}] as never });
    for (const not of ["writes", "recovery", "change-templates", "verify", "oob", "schemathesis"]) expect(withAll.map((step) => step.tool)).not.toContain(not);
    // And with every step named that a retest can name, nothing but GET, HEAD, OPTIONS and, on Deep, POST can leave: that is the proxy's rule, not the plan's.
    expect(withAll.every((step) => step.identity === undefined || step.identity.label === "alice")).toBe(true);
  });

  it("signs in as nobody when it names nobody, whatever else the configuration says", () => {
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
