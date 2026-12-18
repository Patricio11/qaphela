import { redactSecrets } from "@/lib/engine/redact";
import { REPO_DIR, SKIPPED_DIRS } from "./trivy";

/**
 * syft lists the packages of the source as a software bill of materials (SBOM), in the CycloneDX
 * format. Pure: the command, and the reading of what it prints.
 *
 * It reads lockfiles and manifests, in a container without a network, and builds nothing. The list is
 * stored with the scan, so that what a project was made of on a given day can be handed over or
 * looked up later without the source.
 */

/** syft looks for a newer version of itself when it starts. It has no network here, and is told not to. */
export const SYFT_ENV = { SYFT_CHECK_FOR_APP_UPDATE: "false" };

/** The scan. The SBOM is all of stdout. The folders the other steps leave out are left out here too. */
export function syftCommand(): string[] {
  return ["scan", `dir:${REPO_DIR}`, "--output", "cyclonedx-json", "--source-name", "source", "--quiet", ...SKIPPED_DIRS.flatMap((one) => ["--exclude", `./**/${one}/**`])];
}

export interface SbomPackage {
  name: string;
  version: string | null;
  /** The package URL, which names the ecosystem: `pkg:npm/lodash@4.17.20`. */
  purl: string | null;
  /** The files that name it, relative to the source folder. */
  files: string[];
}

export interface Sbom {
  /** `1.6`, as the document says. */
  specVersion: string;
  toolVersion: string | null;
  packages: SbomPackage[];
  /** The files the packages were read from, each once. */
  files: string[];
  /** The document as it is stored: what syft wrote, with anything that looks like a credential masked. */
  document: Record<string, unknown>;
}

const MOST_TEXT = 2000;
const text = (value: unknown): string | null => (typeof value === "string" && value.length > 0 ? value : null);

/** `https://name:token@host/x` in a lockfile is a credential. The name and the token are taken out. */
const withoutUserinfo = (value: string) => value.replace(/\b([a-z][a-z0-9+.-]*:\/\/)[^/\s@"']+@/gi, "$1");

/** Every text of the document, masked and cut. A lockfile can name a private registry with a token in its address. */
function cleaned(value: unknown): unknown {
  if (typeof value === "string") return redactSecrets(withoutUserinfo(value)).slice(0, MOST_TEXT);
  if (Array.isArray(value)) return value.map(cleaned);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, each]) => [key, cleaned(each)]));
  return value;
}

/** Read what syft printed. Null when it is not a CycloneDX document. */
export function parseSbom(stdout: string): Sbom | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const document = cleaned(parsed) as Record<string, unknown>;
  const specVersion = text(document.specVersion);
  if (document.bomFormat !== "CycloneDX" || !specVersion) return null;
  const components = Array.isArray(document.components) ? (document.components as Record<string, unknown>[]) : [];

  const packages: SbomPackage[] = [];
  for (const one of components) {
    const name = one && typeof one === "object" ? text(one.name) : null;
    // A component of the type `file` is a lockfile itself, not a package.
    if (!name || one.type === "file") continue;
    const properties = Array.isArray(one.properties) ? (one.properties as Record<string, unknown>[]) : [];
    const files = properties.filter((each) => /^syft:location:\d+:path$/.test(String(each?.name))).map((each) => String(each.value).replace(/^\/+/, ""));
    packages.push({ name, version: text(one.version), purl: text(one.purl), files: [...new Set(files)].sort() });
  }
  const tools = (document.metadata as { tools?: { components?: { name?: unknown; version?: unknown }[] } } | undefined)?.tools?.components;
  const syft = Array.isArray(tools) ? tools.find((each) => each?.name === "syft") : undefined;
  return { specVersion, toolVersion: text(syft?.version), packages, files: [...new Set(packages.flatMap((one) => one.files))].sort(), document };
}

/** The ecosystem of a package, from its package URL: `npm`, `composer`, `pypi`. Null when it has none. */
export function ecosystemOfPurl(purl: string | null): string | null {
  return /^pkg:([a-z0-9.+-]+)\//i.exec(purl ?? "")?.[1]?.toLowerCase() ?? null;
}
