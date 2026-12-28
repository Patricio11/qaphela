import { describe, expect, it } from "vitest";
import { IMAGE_NAME } from "@/lib/docker/save-image";
import { normaliseImagePackages, normaliseTrivyPackages } from "@/lib/engine/normalisers/deps";
import { parseTrivyOutput, trivyImageCommand } from "@/lib/runners/trivy";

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
