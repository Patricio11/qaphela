import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { IMAGES } from "@/lib/docker/images";
import { planFor, toolsFor } from "@/lib/scan/plan";
import { ecosystemOfPurl, parseSbom, type Sbom, SYFT_ENV, syftCommand } from "@/lib/runners/syft";
import { SKIPPED_DIRS } from "@/lib/runners/trivy";
import { PLANTED_COMPOSER, PLANTED_NPM } from "../fixtures/planted-repo.mjs";

// Real output of syft over tests/fixtures/planted-repo.mjs.
const raw = readFileSync("tests/fixtures/syft.json", "utf8");
const sbom = parseSbom(raw) as Sbom;
const withComponent = (component: Record<string, unknown>) => {
  const document = JSON.parse(raw) as { components: unknown[] };
  document.components.push(component);
  return parseSbom(JSON.stringify(document)) as Sbom;
};

describe("the command", () => {
  const cmd = syftCommand();

  it("reads the source folder and writes CycloneDX", () => {
    expect(cmd.slice(0, 4)).toEqual(["scan", "dir:/repo", "--output", "cyclonedx-json"]);
    // Nothing that reads an image or a registry.
    expect(cmd.join(" ")).not.toMatch(/registry:|docker:|--from/);
    expect(SYFT_ENV.SYFT_CHECK_FOR_APP_UPDATE).toBe("false");
  });

  it("leaves out the folders the other steps leave out", () => {
    const excluded = cmd.filter((_, i) => cmd[i - 1] === "--exclude");
    expect(excluded).toEqual(SKIPPED_DIRS.map((one) => `./**/${one}/**`));
    expect(excluded).toContain("./**/node_modules/**");
  });
});

describe("where the step is", () => {
  it("on Standard and Deep, not on Recon, before the steps that check the packages", () => {
    expect(toolsFor("recon").map((one) => one.tool)).not.toContain("syft");
    for (const profile of ["standard", "deep"] as const) {
      const plan = planFor(profile).map((one) => one.tool);
      expect(plan.indexOf("syft")).toBe(plan.indexOf("trivy") - 1);
      expect(toolsFor(profile).find((one) => one.tool === "syft")).toMatchObject({ critical: false, intrusive: false });
    }
  });

  it("its image is pinned by digest", () => {
    expect(IMAGES.syft.ref).toMatch(/^ghcr\.io\/anchore\/syft@sha256:[0-9a-f]{64}$/);
  });
});

describe("reading the SBOM", () => {
  it("lists every package of the project's lockfiles, with its version and where it is named", () => {
    expect(sbom.specVersion).toBe("1.7");
    expect(sbom.toolVersion).toBe("1.57.2");
    expect(sbom.files).toEqual(["composer.lock", "package-lock.json", "tools/package-lock.json"]);
    const listed = sbom.packages.map((one) => `${one.files.join()}: ${one.name} ${one.version}`).sort();
    expect(listed).toEqual(
      [
        ...Object.entries(PLANTED_COMPOSER).map(([name, version]) => `composer.lock: ${name} ${version}`),
        ...Object.entries(PLANTED_NPM).map(([name, version]) => `package-lock.json: ${name} ${version}`),
        "package-lock.json: planted 1.0.0",
        "tools/package-lock.json: lodash 4.17.20",
        "tools/package-lock.json: planted 1.0.0",
      ].sort(),
    );
    expect(sbom.packages.find((one) => one.name === "minimist")?.purl).toBe("pkg:npm/minimist@1.2.5");
  });

  it("a lockfile is not a package, and nothing under node_modules or vendor is listed", () => {
    expect(sbom.packages.some((one) => one.name.includes(".lock") || one.name.includes("package-lock"))).toBe(false);
    expect(JSON.stringify(sbom.document)).not.toMatch(/node_modules|vendor\//);
    expect(sbom.packages.map((one) => one.name)).not.toContain("handlebars");
  });

  it("keeps the document as syft wrote it", () => {
    expect(sbom.document).toEqual(JSON.parse(raw));
  });

  it("what is not a CycloneDX document is not read", () => {
    for (const not of ["", "not json", "[]", "null", '{"components":[]}', '{"bomFormat":"SPDX","specVersion":"2.3"}', '{"bomFormat":"CycloneDX"}']) expect(parseSbom(not)).toBeNull();
    expect(parseSbom('{"bomFormat":"CycloneDX","specVersion":"1.7"}')?.packages).toEqual([]);
  });

  it("a credential in a lockfile's address is not stored", () => {
    const made = withComponent({
      type: "library",
      name: "private-thing",
      version: "1.0.0",
      purl: "pkg:npm/private-thing@1.0.0",
      externalReferences: [{ type: "distribution", url: "https://deploy:tok3n-9f2c1a77@registry.example.test/private-thing-1.0.0.tgz" }],
      properties: [
        { name: "syft:location:0:path", value: "/package-lock.json" },
        { name: "resolved", value: "git+ssh://git:s3cr3t-key@example.test/x.git?api_key=abcd1234efgh" },
        { name: "note", value: "Authorization: Bearer abcdefgh12345678" },
      ],
    });
    const stored = JSON.stringify(made.document);
    for (const secret of ["tok3n-9f2c1a77", "s3cr3t-key", "abcd1234efgh", "abcdefgh12345678", "deploy:"]) expect(stored).not.toContain(secret);
    expect(stored).toContain("https://registry.example.test/private-thing-1.0.0.tgz");
    expect(made.packages.at(-1)).toEqual({ name: "private-thing", version: "1.0.0", purl: "pkg:npm/private-thing@1.0.0", files: ["package-lock.json"] });
  });

  it("a package that two files name has both, each once and in order", () => {
    const location = (n: number, value: string) => ({ name: `syft:location:${n}:path`, value });
    const made = withComponent({ type: "library", name: "twice", properties: [location(0, "/b/package-lock.json"), location(1, "/a/package-lock.json"), location(2, "/b/package-lock.json"), { name: "syft:location:0:layerID", value: "x" }] });
    expect(made.packages.at(-1)?.files).toEqual(["a/package-lock.json", "b/package-lock.json"]);
    expect(made.files).toContain("a/package-lock.json");
  });

  it("a text that is far too long is cut", () => {
    const made = withComponent({ type: "library", name: "long", description: "x".repeat(50_000) });
    expect(JSON.stringify(made.document).length).toBeLessThan(raw.length + 3000);
    expect(made.packages.at(-1)).toEqual({ name: "long", version: null, purl: null, files: [] });
  });

  it("names the ecosystem from the package URL", () => {
    expect(ecosystemOfPurl("pkg:composer/laravel/framework@v5.5.40")).toBe("composer");
    expect(ecosystemOfPurl("pkg:NPM/x@1")).toBe("npm");
    expect(ecosystemOfPurl("lodash")).toBeNull();
    expect(ecosystemOfPurl(null)).toBeNull();
  });
});
