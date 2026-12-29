/**
 * The pinned image set. A remote image is pinned by digest, never by tag alone: a tag can be
 * moved to different content, a digest cannot. The tag is kept only so a person can read it.
 *
 * To add or bump an image: pull the tag, read its digest with
 * `docker images --digests`, and change it here in the same commit as the runner that uses it.
 */
export interface RemoteImage {
  kind: "remote";
  key: string;
  name: string;
  tag: string;
  digest: string;
  purpose: string;
  /** `name@sha256:...`, the only reference ever passed to Docker. */
  ref: string;
}

export interface LocalImage {
  kind: "local";
  key: string;
  /** `name:tag`. Built from this repository, so there is no registry digest; the image id is recorded per scan. */
  ref: string;
  /** Build context, relative to scanner-images/. */
  context: string;
  purpose: string;
}

export type PinnedImage = RemoteImage | LocalImage;

function remote(key: string, name: string, tag: string, digest: string, purpose: string): RemoteImage {
  return { kind: "remote", key, name, tag, digest, purpose, ref: `${name}@${digest}` };
}

export const IMAGES = {
  helloWorld: remote(
    "helloWorld",
    "hello-world",
    "linux",
    "sha256:5e22040d441e5fb3aed38368acbe8486b575d7018df38dbdfbc7311fbb2ef3a9",
    "Self-test: proves a container can run and its output can be read",
  ),
  httpx: remote(
    "httpx",
    "projectdiscovery/httpx",
    "v1.7.1",
    "sha256:4458ef60897c6abd1d93f7efa82c10c23b783d8ec974e2abd17e4711ff52cb41",
    "Recon: live hosts and technology fingerprint",
  ),
  katana: remote(
    "katana",
    "projectdiscovery/katana",
    "v1.9.0",
    "sha256:5ef26e3fe506130acd818f098e63c4b295b399af501df29a9509d5c872b5e456",
    "Recon: the crawl, with and without a headless browser",
  ),
  testssl: remote(
    "testssl",
    "drwetter/testssl.sh",
    "3.2",
    "sha256:4d416222ad11e88e16c715e99ebb159a8f535e2f052dd722099e0a3955202e82",
    "DAST: the TLS and certificate report",
  ),
  zap: remote(
    "zap",
    "zaproxy/zap-stable",
    "2.17.1",
    "sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c",
    "DAST: passive scan always, active scan on the Deep profile",
  ),
  schemathesis: remote(
    "schemathesis",
    "schemathesis/schemathesis",
    "4.36.1",
    "sha256:a7fcd4110283d101904d504e612dab7b9d31b6d749282e5d3922dd05d651d143",
    "DAST: API testing from the target's OpenAPI specification, read-only",
  ),
  syft: remote(
    "syft",
    "ghcr.io/anchore/syft",
    // Not the newest: v1.58.0 was two days old when this was pinned (2026-12-18).
    "v1.57.2",
    "sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a",
    "Supply chain: the list of the packages of the source (SBOM), stored with the scan",
  ),
  gitleaks: remote(
    "gitleaks",
    "ghcr.io/gitleaks/gitleaks",
    "v8.30.1",
    "sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
    "Secrets: keys and passwords in the source and its history, and in the scripts the target sends to a browser",
  ),
  trivy: remote(
    "trivy",
    "ghcr.io/aquasecurity/trivy",
    // Not 0.69.4 to 0.69.6: those were published by an attacker in March 2026 (GHSA-69fq-xp46-6x23).
    "0.77.0",
    "sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36",
    "Supply chain: known vulnerabilities in the packages of the source, and the configuration of Dockerfiles and infrastructure files",
  ),
  osvScanner: remote(
    "osvScanner",
    "ghcr.io/google/osv-scanner",
    "v2.7.1",
    "sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde",
    "Supply chain: known vulnerabilities in the packages of the source, from the OSV database",
  ),
  nuclei: {
    kind: "local",
    key: "nuclei",
    // nuclei v3.11.1 by digest, with nuclei-templates v10.5.4 by checksum, baked in (see its Dockerfile). `r2`: our own sorting of them.
    ref: "qaphela/nuclei:3.11.1-t10.5.4-r2",
    context: "nuclei",
    purpose: "DAST: known CVEs, misconfigurations and exposures, from a pinned template set",
  } satisfies LocalImage as LocalImage,
  opengrep: {
    kind: "local",
    key: "opengrep",
    // Opengrep v2.1.0 by checksum, with our own rules baked in (see its Dockerfile). `r1`: the first set of rules.
    ref: "qaphela/opengrep:2.1.0-r2",
    context: "opengrep",
    purpose: "SAST: the source read with Qaphela's own rules for JavaScript, TypeScript and PHP",
  } satisfies LocalImage as LocalImage,
  oob: {
    kind: "local",
    key: "oob",
    ref: "qaphela/oob:0.1.0",
    context: "oob",
    purpose: "DAST: the out-of-band listener and its probe, for blind server-side request forgery",
  } satisfies LocalImage as LocalImage,
  payStandIn: {
    kind: "local",
    key: "payStandIn",
    ref: "qaphela/pay-standin:0.1.0",
    context: "pay-standin",
    purpose: "Payment checks: a stand-in payment provider that charges no card, for a disposable target without a route out",
  } satisfies LocalImage as LocalImage,
  capture: {
    kind: "local",
    key: "capture",
    ref: "qaphela/capture:0.1.0",
    context: "capture",
    purpose: "DAST: what a disposable target in Docker itself sends, read with TShark and cleaned before it leaves the container",
  } satisfies LocalImage as LocalImage,
  egressProxy: {
    kind: "local",
    key: "egressProxy",
    ref: "qaphela/egress-proxy:0.39.0",
    context: "egress-proxy",
    purpose: "Scope enforcement: the only way out of a scan network",
  } satisfies LocalImage as LocalImage,
} as const;

export type ImageKey = keyof typeof IMAGES;

export const ALL_IMAGES: PinnedImage[] = Object.values(IMAGES);
export const LOCAL_IMAGES: LocalImage[] = ALL_IMAGES.filter((i): i is LocalImage => i.kind === "local");
