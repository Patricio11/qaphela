import type { IdentityRef } from "@/db/schema";
import { IMAGES, type PinnedImage } from "@/lib/docker/images";
import type { Profile } from "@/lib/engine/types";
import type { StepPlan } from "./steps";
import type { ToolStep } from "./tool-env";
import { httpxStep } from "./tools/httpx";
import { signInStep } from "./tools/identity";
import { katanaStep } from "./tools/katana";
import { nucleiStep } from "./tools/nuclei";
import { oobStep } from "./tools/oob";
import { schemathesisStep } from "./tools/schemathesis";
import { testsslStep } from "./tools/testssl";
import { zapStep } from "./tools/zap";

/**
 * What each profile runs, in order (ROADMAP.md appendix B). This table is the only place that
 * decides it: the scan page, the target form and the worker all read from here.
 */
export interface PlannedTool {
  tool: string;
  title: (profile: Profile) => string;
  image: PinnedImage;
  profiles: Profile[];
  /** When this step fails the scan stops: there is nothing for the later steps to work on. */
  critical: boolean;
  /** True when the step sends crafted requests, not only reads. Such a step runs on Deep only. */
  intrusive: boolean;
  run: ToolStep;
}

const ALL: Profile[] = ["recon", "standard", "deep"];
const SCANNING: Profile[] = ["standard", "deep"];

export const TOOLS: PlannedTool[] = [
  { tool: "httpx", title: () => "Probe the target and fingerprint its stack", image: IMAGES.httpx, profiles: ALL, critical: true, intrusive: false, run: httpxStep },
  { tool: "katana", title: () => "Crawl the target and map what is there", image: IMAGES.katana, profiles: ALL, critical: false, intrusive: false, run: katanaStep },
  { tool: "testssl", title: () => "Test the TLS configuration and certificate", image: IMAGES.testssl, profiles: ALL, critical: false, intrusive: false, run: testsslStep },
  {
    tool: "zap",
    title: (profile) => (profile === "deep" ? "Scan with OWASP ZAP: passive, then active" : "Scan with OWASP ZAP: passive only"),
    image: IMAGES.zap,
    profiles: SCANNING,
    critical: false,
    intrusive: false,
    run: zapStep,
  },
  {
    tool: "nuclei",
    title: (profile) => (profile === "deep" ? "Check for known CVEs, misconfigurations and exposures: full template set" : "Check for known CVEs, misconfigurations and exposures"),
    image: IMAGES.nuclei,
    profiles: SCANNING,
    critical: false,
    intrusive: false,
    run: nucleiStep,
  },
  { tool: "schemathesis", title: () => "Test the API against its OpenAPI specification, read-only", image: IMAGES.schemathesis, profiles: SCANNING, critical: false, intrusive: false, run: schemathesisStep },
  { tool: "oob", title: () => "Probe for server-side request forgery with the out-of-band listener", image: IMAGES.oob, profiles: ["deep"], critical: false, intrusive: true, run: oobStep },
];

export const PROXY_STEP: StepPlan = { tool: "egress-proxy", title: "Start the egress proxy", imageRef: IMAGES.egressProxy.ref };

export function toolsFor(profile: Profile): PlannedTool[] {
  return TOOLS.filter((tool) => tool.profiles.includes(profile));
}

/** One step after the proxy, and what runs it. */
export interface PlannedStep extends StepPlan {
  critical: boolean;
  identity?: IdentityRef;
  run: ToolStep;
}

/**
 * Everything after the proxy, in order. The signed-in steps come last: by then the map of what
 * anyone can reach is complete, so what only an identity reaches stands out. They read and never
 * write, on every profile.
 */
export function planFor(profile: Profile, identities: IdentityRef[] = []): PlannedStep[] {
  const anonymous = toolsFor(profile).map((tool) => ({ tool: tool.tool, title: tool.title(profile), imageRef: tool.image.ref, critical: tool.critical, run: tool.run }));
  const signedIn = identities.flatMap((identity): PlannedStep[] => [
    { tool: "sign-in", title: `Sign in as ${identity.label}`, imageRef: IMAGES.egressProxy.ref, critical: false, identity, run: signInStep },
    { tool: "katana", title: `Crawl the target as ${identity.label}`, imageRef: IMAGES.katana.ref, critical: false, identity, run: katanaStep },
    ...(SCANNING.includes(profile) ? [{ tool: "zap", title: `Scan what only ${identity.label} reached with OWASP ZAP: passive only`, imageRef: IMAGES.zap.ref, critical: false, identity, run: zapStep }] : []),
  ]);
  return [...anonymous, ...signedIn];
}

/** The steps of a scan as the scan page lists them, the proxy first. */
export function stepsFor(profile: Profile, identities: IdentityRef[] = []): StepPlan[] {
  return [PROXY_STEP, ...planFor(profile, identities).map(({ tool, title, imageRef }) => ({ tool, title, imageRef }))];
}

/** Every image a scan on this profile needs, each once. */
export function imagesFor(profile: Profile): PinnedImage[] {
  const images = new Map<string, PinnedImage>([[IMAGES.egressProxy.key, IMAGES.egressProxy]]);
  for (const tool of toolsFor(profile)) images.set(tool.image.key, tool.image);
  return [...images.values()];
}
