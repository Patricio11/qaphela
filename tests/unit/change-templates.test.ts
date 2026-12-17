import { beforeEach, describe, expect, it, vi } from "vitest";
import type { RunResult } from "@/lib/docker/run";
import type { ChangeTemplate } from "@/lib/runners/nuclei-reviewed";
import { stepsFor } from "@/lib/scan/plan";
import type { ToolEnv } from "@/lib/scan/tool-env";
import { changeTemplatesStep } from "@/lib/scan/tools/change-templates";
import { type Change, isUnsettled, needsPerson, opWord, whatToDo } from "@/lib/writes/change-words";

const { runTool, ledger } = vi.hoisted(() => ({ runTool: vi.fn<(env: unknown, options: { cmd: string[] }) => Promise<RunResult>>(), ledger: { unsettled: [] as (string | null)[], matched: [] as string[], sent: 2 } }));
vi.mock("@/lib/scan/tool-env", async (original) => ({ ...(await original<typeof import("@/lib/scan/tool-env")>()), runTool }));
vi.mock("@/lib/writes/changes", async (original) => ({
  ...(await original<typeof import("@/lib/writes/changes")>()),
  unsettledOn: async () => ledger.unsettled.shift() ?? null,
  templateMatched: async (_db: unknown, _clock: unknown, of: { path: string }) => ledger.matched.push(of.path) > 0,
  templateSent: async () => ledger.sent,
}));

const template = (id: string, over: Partial<ChangeTemplate> = {}): ChangeTemplate => ({ id, path: `/opt/nuclei-templates/http/${id}.yaml`, sha256: "a".repeat(64), standard: true, posts: false, class: "additive", reason: "Writes a harmless text.", reviewer: "A Person", date: "2026-12-17", leaves: "A text file in /tmp", ...over });
const modifying = (id: string) => template(id, { class: "state-modifying", leaves: "Overwrites config.txt" });

describe("the step for templates that change the target", () => {
  const events: string[] = [];
  const said: string[] = [];
  let contained: (string | null)[] = [];
  const env = (templates = [template("one"), template("two")], refused: string | null = null) =>
    ({
      ctx: {}, baseUrl: "http://shop:8080/", targetId: "t", scanId: "s", scope: { origins: [{ host: "shop", port: 8080 }], pathPrefixes: ["/"] }, signal: new AbortController().signal, log: { system: (line: string) => void said.push(line) },
      state: { changeTemplates: { templates, refused }, stillContained: async () => (events.push("checked"), contained.shift() ?? null) },
      proxy: { proxyUrl: "http://egress:8080", entries: [], changePort: async (one: { id: string } | null) => (events.push(one ? `open ${one.id}` : "close"), one ? `http://egress:4${one.id.length}000` : null) },
      store: async (drafts: unknown[]) => ({ observations: drafts.length, findingsNew: drafts.length, findingsSeenBefore: 0 }),
    }) as unknown as ToolEnv;
  const answer = (stdout = "", about: Partial<RunResult> = {}): RunResult => ({ exitCode: 0, stdout, stdoutTruncated: false, timedOut: false, durationMs: 1000, ...about });
  const hit = (id: string) => JSON.stringify({ "template-id": id, "matched-at": "http://shop:8080/tmp/x.txt", url: "http://shop:8080/", info: { name: id, severity: "critical", tags: ["rce"] } });
  beforeEach(() => {
    events.length = 0;
    said.length = 0;
    contained = [];
    Object.assign(ledger, { unsettled: [], matched: [], sent: 2 });
    runTool.mockReset().mockImplementation(async (_env, { cmd }) => (events.push(`nuclei through ${cmd[cmd.indexOf("-proxy") + 1]}`), answer()));
  });

  it("checks the containment before each, gives each a port of its own, and closes it", async () => {
    const done = await changeTemplatesStep(env());
    const one = ["checked", "open one", "nuclei through http://egress:43000", "close"];
    expect(events).toEqual([...one, ...one.map((event) => event.replace("open one", "open two"))]);
    expect(done.summary).toContain("2 of 2 approved templates run, 4 requests sent.");
    expect(done.summary).toContain("2 templates reported no match. That does not prove that nothing was made.");
  });
  it("holds one that changes what is there to the same controls", async () => {
    const done = await changeTemplatesStep(env([template("one"), modifying("two")]));
    const one = ["checked", "open one", "nuclei through http://egress:43000", "close"];
    expect(events).toEqual([...one, ...one.map((event) => event.replace("open one", "open two"))]);
    expect(said).toEqual([expect.stringContaining("It leaves: A text file in /tmp"), expect.stringContaining("It changes or deletes: Overwrites config.txt")]);
    expect(done.summary).toContain("2 templates reported no match. That does not prove that nothing was made, changed or deleted.");
    for (const [problem, at] of [["Containment is not verified.", () => (contained = [null, "Containment is not verified."])], ["An earlier change on this target is unresolved.", () => (ledger.unsettled = [null, "An earlier change on this target is unresolved."])]] as const) {
      events.length = 0;
      at();
      await expect(changeTemplatesStep(env([template("one"), modifying("two")]))).rejects.toThrow(`Stopped before two: ${problem}`);
      expect(events.filter((event) => event.startsWith("open")), problem).toEqual(["open one"]);
    }
    contained = ["Containment is not verified."];
    events.length = 0;
    await expect(changeTemplatesStep(env([modifying("two")]))).rejects.toThrow("Not run: Containment is not verified.");
    await expect(changeTemplatesStep(env([modifying("two")], "Nobody approved changes for this scan."))).rejects.toThrow("Not run: Nobody approved");
    expect(events).toEqual(["checked"]);
  });
  it("says of a match of such a one that it has to be put back, and never that something is left", async () => {
    runTool.mockResolvedValueOnce(answer(hit("one"))).mockResolvedValueOnce(answer(hit("two")));
    const { summary } = await changeTemplatesStep(env([template("one"), modifying("two")]));
    expect(ledger.matched).toEqual([template("one").path, template("two").path]);
    expect(summary).toContain("what it leaves is probably on the target: one. A person has to remove it.");
    expect(summary).toContain("what it changes or deletes is probably changed or gone: two. Qaphela does not revert it. A person has to put it back.");
  });
  it("starts nothing that was refused, is not contained, or while a change is unresolved", async () => {
    await expect(changeTemplatesStep(env(undefined, "Nobody approved changes for this scan."))).rejects.toThrow("Not run: Nobody approved");
    contained = ["Containment is not verified."];
    await expect(changeTemplatesStep(env())).rejects.toThrow("Not run: Containment is not verified.");
    ledger.unsettled = ["An earlier change is unresolved."];
    await expect(changeTemplatesStep(env())).rejects.toThrow("Not run: An earlier change is unresolved.");
    expect(runTool).not.toHaveBeenCalled();
    expect(events.filter((event) => event.startsWith("open"))).toEqual([]);
  });
  it("stops before the next when the first one was lost, or the containment is gone", async () => {
    ledger.unsettled = [null, "An earlier change on this target is unresolved."];
    await expect(changeTemplatesStep(env())).rejects.toThrow(/^Stopped before two: An earlier change .* 1 of 2 approved templates run/);
    contained = [null, "Containment is not verified."];
    await expect(changeTemplatesStep(env())).rejects.toThrow(/^Stopped before two: Containment/);
    expect(runTool).toHaveBeenCalledTimes(2);
  });
  it("does not end well when the last one was lost", async () => {
    ledger.unsettled = [null, "An earlier change on this target is unresolved."];
    await expect(changeTemplatesStep(env([template("one")]))).rejects.toThrow(/1 of 1 approved template run.* unresolved\.$/);
  });
  it("hands a match to a person and says so, and takes no result of another template", async () => {
    runTool.mockResolvedValueOnce(answer(`${hit("one")}\n${hit("stranger")}`)).mockResolvedValueOnce(answer(hit("stranger")));
    const { summary } = await changeTemplatesStep(env());
    expect(ledger.matched).toEqual([template("one").path]);
    expect(summary).toContain("1 finding reported, 1 of them new. A match, so what it leaves is probably on the target: one. A person has to remove it. 1 template reported no match.");
  });
  it("says when a template sent nothing, and when one was cut short", async () => {
    ledger.sent = 0;
    runTool.mockResolvedValueOnce(answer("", { timedOut: true, exitCode: 137 }));
    const { summary } = await changeTemplatesStep(env());
    expect(summary).toContain("Sent nothing, so the target was not checked for it: one, two.");
    expect(summary).toContain("Stopped at the limit of 3 minutes: one.");
  });
  it("closes the port and stops when nuclei fails, or a file is not the reviewed one", async () => {
    for (const exitCode of [2, 97]) {
      events.length = 0;
      runTool.mockResolvedValueOnce(answer("", { exitCode }));
      await expect(changeTemplatesStep(env())).rejects.toThrow(exitCode === 97 ? "Nothing was sent" : "code 2");
      expect(events.filter((event) => /^(open|close)/.test(event))).toEqual(["open one", "close"]);
    }
  });
  it("is in the plan of a scan only when there are such templates, and then last", () => {
    expect(stepsFor("deep", {}).map((step) => step.tool)).not.toContain("change-templates");
    expect(stepsFor("standard", { changeTemplates: [template("one")] }).at(-1)?.tool).toBe("change-templates");
  });
});

it("a lost request of a template needs a person, who is told what to look for", () => {
  const change = { kind: "template", op: "probe", method: "GET", url: "http://shop/x", state: "unresolved", cleanup: "none", template: { id: "one", path: "/one.yaml", sha256: "a", reviewer: "A Person", leaves: "A text file in /tmp" } } as Change;
  expect([isUnsettled(change), needsPerson(change)]).toEqual([true, true]);
  expect(whatToDo(change)).toBe("Look for what this template leaves: A text file in /tmp. If it is there, remove it, and then look again that it is gone. Qaphela does not remove it.");
  expect(opWord(change)).toBe("Request of the nuclei template one");
  // One that changes what is there: nothing is to be removed, something is to be put back.
  const changed = { ...change, template: { ...change.template!, class: "state-modifying", leaves: "Overwrites config.txt" } } as Change;
  expect(whatToDo(changed)).toBe("Look at what this template changes or deletes: Overwrites config.txt. If it was changed or is gone, put back what was there, and then look again that it is right. Qaphela does not revert it automatically.");
  const answered = { ...change, state: "response_received" } as Change;
  expect([isUnsettled(answered), needsPerson(answered), needsPerson({ ...answered, cleanup: "manual" })]).toEqual([false, false, true]);
});
