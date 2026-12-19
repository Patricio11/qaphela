import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { RunResult } from "@/lib/docker/run";
import { existsSync, readFileSync } from "node:fs";
import { NUCLEI_RAW } from "@/lib/runners/nuclei-left-out";
import { NUCLEI_QUARANTINED } from "@/lib/runners/nuclei-quarantine";
import { NUCLEI_FAMILIES } from "@/lib/runners/nuclei-families";
import { type Review, REVIEWS, type ReviewedTemplate } from "@/lib/runners/nuclei-reviewed";
import type { ToolEnv } from "@/lib/scan/tool-env";
import { nucleiStep } from "@/lib/scan/tools/nuclei";

const runTool = vi.hoisted(() => vi.fn<(env: unknown, options: { cmd: string[]; entrypoint: string[]; readOnlyMounts: { hostPath: string }[]; timeoutMs: number }) => Promise<RunResult>>());
vi.mock("@/lib/scan/tool-env", async (original) => ({ ...(await original<typeof import("@/lib/scan/tool-env")>()), runTool }));

/** A target without a port in its address gets two runs of nuclei: the raw templates first (lib/runners/nuclei.ts). */
describe("the nuclei step", () => {
  const stored: string[][] = [];
  const held: (string[] | null)[] = [];
  const file = (id: string, about: Partial<ReviewedTemplate> = {}): ReviewedTemplate => ({ id, path: `/opt/nuclei-templates/http/${id}.yaml`, sha256: "a".repeat(64), standard: true, posts: false, ...about });
  const review = (about: Partial<Review>): Review => ({ id: "r", class: "read-only", reason: "Only opens a page.", reviewer: "A Person", date: "2026-12-17", leavesBehind: null, uat: false, templates: [], ...about });
  const own = REVIEWS.splice(0);
  afterAll(() => void REVIEWS.splice(0, REVIEWS.length, ...own));
  const said: string[] = [];
  const env = (baseUrl: string, profile = "standard", technologies?: string[]) => {
    const { hostname, port, protocol } = new URL(baseUrl);
    return {
      baseUrl, profile, state: { siteMap: [{ url: baseUrl }], ...(technologies ? { seen: { technologies, headers: {} } } : {}) }, log: { system: (line: string) => said.push(line) }, proxy: { proxyUrl: "http://egress:8080", entries: [], methods: async (only: string[] | null) => void held.push(only) },
      scope: { origins: [{ host: hostname, port: Number(port || (protocol === "https:" ? 443 : 80)) }], pathPrefixes: ["/"] },
      store: async (drafts: { location: { value: string } }[]) => (stored.push(drafts.map((one) => one.location.value)), { observations: drafts.length, findingsNew: drafts.length, findingsSeenBefore: 0 }),
    } as unknown as ToolEnv;
  };
  const answer = (about: Partial<RunResult> = {}): RunResult => ({ exitCode: 0, stdout: "", stdoutTruncated: false, timedOut: false, durationMs: 60_000, ...about });
  const hit = (id: string, url: string) => JSON.stringify({ "template-id": id, "matched-at": url, url, info: { name: id, severity: "high", tags: ["lfi"] } });
  const raw = (call: number) => runTool.mock.calls[call]?.[1].cmd.some((arg) => arg.endsWith(":443/") || arg.endsWith(":80/"));
  beforeEach(() => {
    runTool.mockReset();
    stored.length = 0;
    said.length = 0;
    held.length = 0;
    REVIEWS.splice(0, REVIEWS.length, review({ templates: [file("reads"), file("raw", { path: NUCLEI_RAW.find((one) => one.standard)!.path }), file("deep-only", { standard: false })] }));
  });

  it("runs the reviewed files and no others, after a look at their hashes, and takes its folder away", async () => {
    const seen: string[][] = [];
    let folder = "";
    runTool.mockImplementation(async (_env, { readOnlyMounts, entrypoint, cmd }) => {
      folder = readOnlyMounts[0]!.hostPath;
      seen.push([readFileSync(`${folder}/list.txt`, "utf8"), readFileSync(`${folder}/sums`, "utf8")]);
      expect(entrypoint.join(" ")).toContain("sha256sum -c -s /reviewed/sums || exit 97");
      expect(cmd[cmd.indexOf("-templates") + 1]).toBe("/reviewed/list.txt");
      return answer();
    });
    REVIEWS.push(review({ id: "w", class: "additive", uat: true, templates: [file("writes")] }));
    await nucleiStep(env("http://localhost:3000/"));
    expect(seen[0]?.[0]).toContain("/http/reads.yaml\n");
    expect(seen[0]?.join()).not.toMatch(/deep-only|writes/);
    expect(seen[0]?.[1]).toContain(`${"a".repeat(64)}  /opt/nuclei-templates/http/reads.yaml\n`);
    expect(existsSync(folder)).toBe(false);
  });
  it("leaves out, on Standard, the templates of a product the scan saw no sign of, and says so", async () => {
    const lists: string[] = [];
    runTool.mockImplementation(async (_env, { readOnlyMounts }) => (lists.push(readFileSync(`${readOnlyMounts[0]!.hostPath}/list.txt`, "utf8")), answer()));
    const wordpress = NUCLEI_FAMILIES.wordpress![0]!;
    REVIEWS.push(review({ id: "wp", templates: [file("wp", { path: wordpress }), file("wp-deep", { path: NUCLEI_FAMILIES.wordpress![1]!, standard: false })] }));

    const express = await nucleiStep(env("http://localhost:3000/", "standard", ["Express"]));
    expect(lists[0]).toContain("/http/reads.yaml\n");
    expect(lists[0]).not.toContain(wordpress);
    expect(express.summary).toMatch(/^2 reviewed templates, .* 1 template about WordPress did not run, because the scan saw no sign of it\.$/);
    expect(said.join("\n")).toContain("Chosen by technology: 1 template did not run, because neither httpx nor the crawl saw a sign of what they are about: WordPress (1). The target was not checked for what they look for.");

    // The same target, once httpx has named the product.
    said.length = 0;
    const blog = await nucleiStep(env("http://localhost:3000/", "standard", ["WordPress:6.2"]));
    expect(lists[1]).toContain(wordpress);
    expect(blog.summary).not.toContain("did not run, because the scan saw no sign");
    expect(said.join("\n")).toContain("1 template about WordPress run, because the scan saw a sign of it: httpx named WordPress 6.2.");

    // Deep runs every reviewed template, and so does a scan that knows nothing of its target.
    await nucleiStep(env("http://localhost:3000/", "deep", ["Express"]));
    expect(lists[2]).toContain(wordpress);
    expect(lists[2]).toContain(NUCLEI_FAMILIES.wordpress![1]!);
    await nucleiStep(env("http://localhost:3000/"));
    expect(lists[3]).toContain(wordpress);
  });
  it("starts nothing when nothing is reviewed, and says that the target was not checked", async () => {
    REVIEWS.splice(0);
    await expect(nucleiStep(env("http://shop.test/"))).rejects.toThrow(/^Not run: \d+ templates of this profile did not run, because no review says that they only read\. The target was not checked/);
    expect(runTool).not.toHaveBeenCalled();
  });
  it("holds the proxy to the methods of the templates, and lets go of it also when nuclei failed", async () => {
    runTool.mockResolvedValueOnce(answer()).mockResolvedValueOnce(answer({ exitCode: 2 }));
    await nucleiStep(env("http://localhost:3000/", "deep"));
    await expect(nucleiStep(env("http://localhost:3000/", "deep"))).rejects.toThrow();
    expect(held).toEqual([["GET", "HEAD", "OPTIONS"], null, ["GET", "HEAD", "OPTIONS"], null]);
  });
  it("fails out loud when a file is not the one that was reviewed", async () => {
    runTool.mockResolvedValue(answer({ exitCode: 97 }));
    await expect(nucleiStep(env("http://localhost:3000/"))).rejects.toThrow("Nothing was sent: the templates in the image are not the ones that were reviewed.");
    expect(stored).toEqual([]);
  });
  it("says when a review was made or taken back while the scan waited", async () => {
    runTool.mockResolvedValue(answer());
    await nucleiStep({ ...env("http://localhost:3000/"), probes: { templates: 9, digest: "other" } } as ToolEnv);
    expect(said[0]).toContain("have changed since this scan was queued");
  });

  it("runs the raw templates apart, keeps the results of both, and keeps its time limit", async () => {
    runTool.mockResolvedValueOnce(answer({ stdout: hit("raw-one", "https://shop.test:443/a") })).mockResolvedValueOnce(answer({ stdout: hit("other", "https://shop.test/b") }));
    const { summary } = await nucleiStep(env("https://shop.test/"));
    expect([raw(0), raw(1)]).toEqual([true, false]);
    expect(stored).toEqual([["https://shop.test/a", "https://shop.test/b"]]);
    expect(runTool.mock.calls[1]?.[1].timeoutMs).toBe(14 * 60_000);
    expect(summary).toMatch(/^2 reviewed templates, .* \d+ templates of this profile did not run, because no review says that they only read\.$/);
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
      expect(said.find((line) => line.startsWith("In quarantine"))).toContain(`flaw: ${named.join(", ")}. This step did not check the target for these.`);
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
