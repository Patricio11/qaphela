import { mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { systemClock } from "@/lib/clock";
import { IMAGE_NAME, removeLeftoverImages } from "@/lib/docker/save-image";
import { imagePlace, placeOfFinding, whyNotLooked } from "@/lib/engine/diff";
import { normaliseImagePackages, normaliseTrivyPackages } from "@/lib/engine/normalisers/deps";
import { planRetest, READS_THE_SOURCE, sayRetest } from "@/lib/engine/retest";
import { sentencesOf } from "@/lib/report/not-tested";
import { parseTrivyOutput, trivyImageCommand } from "@/lib/runners/trivy";
import { SENDS_NOTHING } from "@/lib/scan/budget";
import { trivyImageStep } from "@/lib/scan/tools/deps";
import * as vulnDb from "@/lib/scan/vuln-db";

vi.mock("@/lib/scan/vuln-db", async (original) => ({ ...(await original<typeof vulnDb>()), ensureTrivyDb: vi.fn() }));

const report = parseTrivyOutput(
  JSON.stringify({
    SchemaVersion: 2,
    Results: [{ Target: "shop (alpine 3.20)", Class: "os-pkgs", Type: "alpine", Packages: [{}, {}], Vulnerabilities: [{ VulnerabilityID: "CVE-2030-0001", PkgName: "openssl", InstalledVersion: "3.0.0", FixedVersion: "3.0.1", Severity: "HIGH", Title: "A flaw" }] }],
  }),
)!;

describe("the packages of a container image", () => {
  it("are findings of the image, apart from the same advisory in the source", () => {
    const [inImage] = normaliseImagePackages(report, "registry.example:5000/shop/web:1.4");
    const [inSource] = normaliseTrivyPackages(report);
    expect(inImage).toMatchObject({ tool: "trivy-image", ruleId: "trivy-image:CVE-2030-0001", severity: "high", category: "deps" });
    expect(inImage?.title).toBe("openssl: CVE-2030-0001 in the image registry.example:5000/shop/web");
    expect(inImage?.fingerprint).not.toBe(inSource?.fingerprint);
  });

  it("stay the same findings when the image is built again under another tag, and are others for another image", () => {
    const of = (name: string) => normaliseImagePackages(report, name)[0]?.fingerprint;
    expect(of("shop/web:1.4")).toBe(of("shop/web:1.5"));
    expect(of("shop/web:1.4")).not.toBe(of("shop/worker:1.4"));
  });

  it("are read from an archive with no network, nothing fetched and no secret looked for", () => {
    const command = trivyImageCommand("/image/image.tar");
    expect(command).toEqual(expect.arrayContaining(["image", "--input", "/image/image.tar", "--skip-db-update", "--offline-scan", "--cache-backend"]));
    expect(command[command.indexOf("--scanners") + 1]).toBe("vuln");
  });

  it("take a name as Docker writes it and nothing that reads as an option or a second command", () => {
    for (const good of ["my-app:latest", "ghcr.io/org/app@sha256:abc123", "node:24-alpine"]) expect(IMAGE_NAME.test(good), good).toBe(true);
    for (const bad of ["--input", "-a", "app latest", "app;rm", "$(x)", ""]) expect(IMAGE_NAME.test(bad), bad).toBe(false);
  });
});

describe("an image that a scan did not read", () => {
  const reported = [{ findingId: "x", step: "trivy-image", identity: null }];
  const scan = (read?: string[]) => ({ done: ["trivy-image"], identities: [], ran: [{ tool: "trivy-image", identity: null, done: true }], ...(read ? { asked: new Map([["trivy-image", new Set(read.map(imagePlace))]]) } : {}) });
  const location = normaliseImagePackages(report, "shop/web:1.4")[0]!.location;
  const where = { place: placeOfFinding(location)!, then: undefined };

  it("gives each finding the image as its place, and a package of the source none", () => {
    expect(where.place).toBe("image shop/web");
    expect(placeOfFinding(normaliseTrivyPackages(report)[0]!.location)).toBeNull();
  });

  it("is said as not looked for, and its findings are not called gone", () => {
    expect(whyNotLooked(reported, scan(["shop/worker"]), where)).toBe("This scan did not look for it: it did not read the image shop/web.");
    expect(whyNotLooked(reported, scan(["shop/web"]), where)).toBeNull();
  });
});

describe("the step over several images", () => {
  /** Docker that has none of the images. */
  const run = async (images: string[], signal = new AbortController().signal) => {
    const looked: string[][] = [];
    const env = { ctx: { clock: systemClock }, state: { images }, signal, docker: { getImage: () => ({ inspect: () => Promise.reject(new Error("no")) }) }, log: { system: () => undefined }, looked: (places: string[]) => looked.push(places), store: () => Promise.resolve({}) };
    vi.spyOn(vulnDb, "ensureTrivyDb").mockResolvedValue({ updatedAt: "2026-12-28T00:00:00Z" } as never);
    const error = await trivyImageStep(env as never).then(() => null, (caught: Error) => caught.message);
    return { looked, error };
  };

  it("fails when none could be read, and names each with its reason in one sentence", async () => {
    const { looked, error } = await run(["not-here:1", "nor-this:2"]);
    expect(looked).toEqual([]);
    expect(error).toContain("Not checked: the image not-here:1, because this computer does not have it");
    expect(sentencesOf(error!)).toHaveLength(2);
  });

  it("stops when the scan is cancelled and does not say that Docker failed", async () => {
    expect((await run(["not-here:1"], AbortSignal.abort())).error).toBe("Cancelled.");
  });
});

describe("a step that sends nothing to the target", () => {
  it("is run when the budget is used up, and a retest of it does not crawl", () => {
    for (const step of READS_THE_SOURCE) expect(SENDS_NOTHING.has(step), step).toBe(true);
    const plan = planRetest([{ findingId: "x", step: "trivy-image", identity: null }], ["trivy-image"]);
    expect(plan).toMatchObject({ ok: true, crawl: false });
    expect(plan.ok && sayRetest(plan, "standard")[0]).toContain("It reads the container images of the project again");
  });
});

describe("images that a worker had saved when it died", () => {
  it("are removed, and nothing else in that folder is", async () => {
    const root = await mkdtemp(path.join(tmpdir(), "images-test-"));
    try {
      for (const name of ["qaphela-image-a1", "qaphela-image-b2", "qaphela-sign-in-x", "other"]) await mkdir(path.join(root, name));
      await writeFile(path.join(root, "qaphela-image-a1", "image.tar"), "x");
      expect(await removeLeftoverImages(root)).toBe(2);
      expect((await readdir(root)).sort()).toEqual(["other", "qaphela-sign-in-x"]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
