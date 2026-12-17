import { beforeEach, describe, expect, it, vi } from "vitest";
import type { RunResult } from "@/lib/docker/run";
import { NUCLEI_QUARANTINED } from "@/lib/runners/nuclei-quarantine";
import type { ToolEnv } from "@/lib/scan/tool-env";
import { nucleiStep } from "@/lib/scan/tools/nuclei";

const runTool = vi.hoisted(() => vi.fn<(env: unknown, options: { cmd: string[]; timeoutMs: number }) => Promise<RunResult>>());
vi.mock("@/lib/scan/tool-env", async (original) => ({ ...(await original<typeof import("@/lib/scan/tool-env")>()), runTool }));

/** A target without a port in its address gets two runs of nuclei: the raw templates first (lib/runners/nuclei.ts). */
describe("the nuclei step", () => {
  const stored: string[][] = [];
  const said: string[] = [];
  const env = (baseUrl: string, profile = "standard") => {
    const { hostname, port, protocol } = new URL(baseUrl);
    return {
      baseUrl, profile, log: { system: (line: string) => said.push(line) }, proxy: { proxyUrl: "http://egress:8080", entries: [] },
      scope: { origins: [{ host: hostname, port: Number(port || (protocol === "https:" ? 443 : 80)) }], pathPrefixes: ["/"] },
      store: async (drafts: { location: { value: string } }[]) => (stored.push(drafts.map((one) => one.location.value)), { observations: drafts.length, findingsNew: drafts.length, findingsSeenBefore: 0 }),
    } as unknown as ToolEnv;
  };
  const answer = (about: Partial<RunResult> = {}): RunResult => ({ exitCode: 0, stdout: "", stdoutTruncated: false, timedOut: false, durationMs: 60_000, ...about });
  const hit = (id: string, url: string) => JSON.stringify({ "template-id": id, "matched-at": url, url, info: { name: id, severity: "high", tags: ["lfi"] } });
  const raw = (call: number) => !runTool.mock.calls[call]?.[1].cmd.includes("/opt/nuclei-templates/standard.txt");
  beforeEach(() => {
    runTool.mockReset();
    stored.length = 0;
    said.length = 0;
  });

  it("runs the raw templates apart, keeps the results of both, and keeps its time limit", async () => {
    runTool.mockResolvedValueOnce(answer({ stdout: hit("raw-one", "https://shop.test:443/a") })).mockResolvedValueOnce(answer({ stdout: hit("other", "https://shop.test/b") }));
    const { summary } = await nucleiStep(env("https://shop.test/"));
    expect([raw(0), raw(1)]).toEqual([true, false]);
    expect(stored).toEqual([["https://shop.test/a", "https://shop.test/b"]]);
    expect(runTool.mock.calls[1]?.[1].timeoutMs).toBe(14 * 60_000);
    expect(summary).toMatch(/\d+ templates left out, because a part of each looks like it changes something\.$/);
  });
  it("runs once when the address has a port", async () => {
    runTool.mockResolvedValue(answer());
    await nucleiStep(env("http://localhost:3000/"));
    expect(runTool).toHaveBeenCalledTimes(1);
    expect(raw(0)).toBe(false);
  });
  it("names the templates in quarantine that the profile would have run, and gives none of them to nuclei", async () => {
    runTool.mockResolvedValue(answer());
    for (const [profile, named] of [["standard", ["CVE-2019-7256"]], ["deep", NUCLEI_QUARANTINED.map((one) => one.id)]] as const) {
      said.length = 0;
      await nucleiStep(env("http://shop.test/", profile));
      expect(said.find((line) => line.startsWith("In quarantine"))).toContain(`flaw: ${named.join(", ")}. The target was not checked for these.`);
    }
    expect(runTool).toHaveBeenCalledTimes(4);
    for (const [, { cmd }] of runTool.mock.calls) for (const one of NUCLEI_QUARANTINED) expect(cmd[cmd.indexOf("-exclude-id") + 1]?.split(",")).toContain(one.id);
  });
  it("says so when either was cut short, and fails when either failed", async () => {
    for (const [first, second] of [[answer({ timedOut: true, exitCode: 137 }), answer()], [answer(), answer({ timedOut: true, exitCode: 137 })]] as const) {
      runTool.mockReset().mockResolvedValueOnce(first).mockResolvedValueOnce(second);
      expect((await nucleiStep(env("http://shop.test/"))).summary).toContain("minute limit, so some templates did not run.");
    }
    for (const [first, second] of [[answer({ exitCode: 2 }), answer()], [answer({ timedOut: true, exitCode: 137 }), answer({ exitCode: 2 })]] as const) {
      runTool.mockReset().mockResolvedValueOnce(first).mockResolvedValueOnce(second);
      await expect(nucleiStep(env("http://shop.test/"))).rejects.toThrow("nuclei exited with code 2.");
    }
  });
});
