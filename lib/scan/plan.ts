import type { IdentityRef, ScanConfig } from "@/db/schema";
import { IMAGES, type PinnedImage } from "@/lib/docker/images";
import { CRAWL } from "@/lib/engine/diff";
import { READS_THE_SOURCE } from "@/lib/engine/retest";
import type { Profile } from "@/lib/engine/types";
import type { StepPlan } from "./steps";
import type { ToolStep } from "./tool-env";
import { accessStep } from "./tools/access";
import { changeTemplatesStep } from "./tools/change-templates";
import { osvStep, syftStep, trivyImageStep, trivyStep } from "./tools/deps";
import { configStep } from "./tools/config";
import { exposureStep } from "./tools/exposure";
import { paymentPagesStep } from "./tools/payment";
import { gitleaksStep, scriptSecretsStep } from "./tools/secrets";
import { headersStep } from "./tools/headers";
import { httpxStep } from "./tools/httpx";
import { signInStep } from "./tools/identity";
import { katanaStep } from "./tools/katana";
import { networkStep } from "./tools/network";
import { nucleiStep } from "./tools/nuclei";
import { oobStep } from "./tools/oob";
import { paymentFlowStep } from "./tools/payment-flow";
import { recoveryStep } from "./tools/recovery";
import { routeVisitorStep } from "./tools/route-visitor";
import { routeChecksStep } from "./tools/routes";
import { opengrepStep } from "./tools/sast";
import { schemathesisStep } from "./tools/schemathesis";
import { sessionStep } from "./tools/session";
import { testsslStep } from "./tools/testssl";
import { trafficStep } from "./tools/traffic";
import { verifyStep } from "./tools/verify";
import { writesStep } from "./tools/writes";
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
/** Tools that send many requests, or crafted ones. They go last. */
const HEAVY = new Set(["zap", "nuclei", "schemathesis", "oob"]);

export const TOOLS: PlannedTool[] = [
  { tool: "httpx", title: () => "Probe the target and fingerprint its stack", image: IMAGES.httpx, profiles: ALL, critical: true, intrusive: false, run: httpxStep },
  { tool: "katana", title: () => "Crawl the target and map what is there", image: IMAGES.katana, profiles: ALL, critical: false, intrusive: false, run: katanaStep },
  { tool: "testssl", title: () => "Test the TLS configuration and certificate", image: IMAGES.testssl, profiles: ALL, critical: false, intrusive: false, run: testsslStep },
  // No container: the proxy opens the connections itself, to the host of the target and to no other.
  { tool: "network", title: (profile) => (profile === "deep" ? "Look what listens beside the application: every port up to 1024 and the usual ports of services" : "Look what listens beside the application, on the usual ports of services"), image: IMAGES.egressProxy, profiles: SCANNING, critical: false, intrusive: false, run: networkStep },
  // These read the source folder and send nothing to the target, down to the source rules.
  { tool: "trivy-image", title: () => "Check the packages of the container images of the project", image: IMAGES.trivy, profiles: SCANNING, critical: false, intrusive: false, run: trivyImageStep },
  { tool: "syft", title: () => "List the packages of the source (SBOM)", image: IMAGES.syft, profiles: SCANNING, critical: false, intrusive: false, run: syftStep },
  { tool: "trivy", title: () => "Check the packages and the configuration files of the source with Trivy", image: IMAGES.trivy, profiles: SCANNING, critical: false, intrusive: false, run: trivyStep },
  { tool: "osv-scanner", title: () => "Check the packages of the source against the OSV database", image: IMAGES.osvScanner, profiles: SCANNING, critical: false, intrusive: false, run: osvStep },
  { tool: "gitleaks", title: () => "Look for secrets in the source and its history", image: IMAGES.gitleaks, profiles: SCANNING, critical: false, intrusive: false, run: gitleaksStep },
  { tool: "opengrep", title: () => "Read the source with Qaphela's own rules for mistakes in the code", image: IMAGES.opengrep, profiles: SCANNING, critical: false, intrusive: false, run: opengrepStep },
  // No container: it works from the route inventory that the scan read when it started.
  { tool: "routes", title: () => "Compare the routes of the source with what its middleware covers", image: IMAGES.egressProxy, profiles: SCANNING, critical: false, intrusive: false, run: routeChecksStep },
  { tool: "gitleaks-scripts", title: () => "Look for secrets in the scripts the target sends to a browser", image: IMAGES.gitleaks, profiles: SCANNING, critical: false, intrusive: false, run: scriptSecretsStep },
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
    title: (profile) => (profile === "deep" ? "Check for known CVEs, misconfigurations and exposures, with every reviewed template" : "Check for known CVEs, misconfigurations and exposures"),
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
 * Everything after the proxy, in order. The signed-in steps come after the visitor's crawl, so what
 * only an identity reaches stands out, and before the tools that send thousands of requests. Those
 * can slow a target down or bring it down, and it then no longer answers a sign-in: the first Deep
 * scan of Juice Shop lost its whole signed-in half that way. They read and never write, on every
 * profile.
 *
 * The write tests and the recovery check are no part of a profile: they are there when a person
 * confirmed something for them on a disposable target, and only then. So are the templates that make something
 * new. They come last of all: what they leave is then in nothing that this scan reads.
 */
export function planFor(profile: Profile, config: Pick<ScanConfig, "identities" | "activeSignedIn" | "writeRecipes" | "recovery" | "paymentFlow" | "changeTemplates" | "traffic" | "retest"> = {}): PlannedStep[] {
  // A retest: the crawl, then only the steps that reported its finding and the ones those work from, in their usual order.
  // It signs in only as the people it names. A recipe, the recovery check, the payment settings or a template is passed on only for a step
  // that the retest names: a retest of a step that reads changes nothing, whatever else its configuration holds.
  if (config.retest) {
    const { signIn = [] } = config.retest;
    const kept = retestTools(config.retest);
    const changes = { ...(kept.has("writes") && config.writeRecipes ? { writeRecipes: config.writeRecipes } : {}), ...(kept.has("recovery") && config.recovery ? { recovery: config.recovery } : {}), ...(kept.has("change-templates") && config.changeTemplates ? { changeTemplates: config.changeTemplates } : {}), ...(kept.has("payment-flow") && config.paymentFlow ? { paymentFlow: config.paymentFlow } : {}) };
    return planFor(profile, { identities: (config.identities ?? []).filter((identity) => signIn.includes(identity.label)), ...changes }).filter((step) => kept.has(step.tool));
  }
  const { identities = [] } = config;
  const anonymous = (heavy: boolean) => toolsFor(profile).filter((tool) => HEAVY.has(tool.tool) === heavy).map((tool): PlannedStep => ({ tool: tool.tool, title: tool.title(profile), imageRef: tool.image.ref, critical: tool.critical, run: tool.run }));
  const signedIn = identities.flatMap((identity): PlannedStep[] => [
    { tool: "sign-in", title: `Sign in as ${identity.label}`, imageRef: IMAGES.egressProxy.ref, critical: false, identity, run: signInStep },
    { tool: "katana", title: `Crawl the target as ${identity.label}`, imageRef: IMAGES.katana.ref, critical: false, identity, run: katanaStep },
    ...(SCANNING.includes(profile) ? [{ tool: "zap", title: `Scan what only ${identity.label} reached with OWASP ZAP: ${profile === "deep" && config.activeSignedIn ? "passive, then active as this identity" : "passive only"}`, imageRef: IMAGES.zap.ref, critical: false, identity, run: zapStep }] : []),
  ]);
  // After the last identity: it compares what everybody reached.
  const access: PlannedStep[] =
    identities.length > 0 && SCANNING.includes(profile) ? [{ tool: "access", title: "Compare what each identity can reach", imageRef: IMAGES.egressProxy.ref, critical: false, run: accessStep }] : [];
  const headers: PlannedStep = { tool: "headers", title: profile === "recon" ? "Check the headers of the answers" : "Check the headers of the answers, and which request headers are believed", imageRef: IMAGES.egressProxy.ref, critical: false, run: headersStep };
  const setup: PlannedStep[] = SCANNING.includes(profile) ? [{ tool: "config", title: "Ask for files and folders that should not be handed out, error pages and source maps", imageRef: IMAGES.egressProxy.ref, critical: false, run: configStep }] : [];
  // Last of the signed-in steps: signing out can end every session of the account.
  const sessions = SCANNING.includes(profile) ? identities.map((identity): PlannedStep => ({ tool: "session", title: `Test the session of ${identity.label}`, imageRef: IMAGES.egressProxy.ref, critical: false, identity, run: sessionStep })) : [];
  // After everything that reads, so no test record is ever crawled or compared, and before the sessions are tested.
  const writes: PlannedStep[] = config.writeRecipes?.length ? [{ tool: "writes", title: "Write tests: try to change records that this scan makes", imageRef: IMAGES.egressProxy.ref, critical: false, run: writesStep }] : [];
  const recovery: PlannedStep[] = config.recovery ? [{ tool: "recovery", title: "Test the password recovery of the throwaway account", imageRef: IMAGES.egressProxy.ref, critical: false, run: recoveryStep }] : [];
  // Only where a person confirmed its settings on a disposable target. After the write tests, so that no order of it is among what they read.
  const paymentFlow: PlannedStep[] = config.paymentFlow ? [{ tool: "payment-flow", title: "Payment checks: pay at the stand-in provider and try to be marked as paid without paying", imageRef: IMAGES.egressProxy.ref, critical: false, run: paymentFlowStep }] : [];
  const templates: PlannedStep[] = config.changeTemplates?.length ? [{ tool: "change-templates", title: "Run the approved nuclei templates that change the target", imageRef: IMAGES.nuclei.ref, critical: false, run: changeTemplatesStep }] : [];
  const payment: PlannedStep[] = SCANNING.includes(profile) ? [{ tool: "payment-pages", title: "List the scripts of the payment pages, and what changed since the last scan", imageRef: IMAGES.egressProxy.ref, critical: false, run: paymentPagesStep }] : [];
  const exposure: PlannedStep[] = SCANNING.includes(profile) ? [{ tool: "exposure", title: "Look at what a visitor is handed for personal, financial, credential and internal information", imageRef: IMAGES.egressProxy.ref, critical: false, run: exposureStep }] : [];
  // After the crawls of everybody and the other reads, and before anything that changes the target: an address of a record is taken from what they reached. In the plan also without a source folder, where it says so and ends.
  const routeVisitor: PlannedStep[] = SCANNING.includes(profile) ? [{ tool: "route-visitor", title: "Ask as a visitor for the routes that the rules of the source report as unchecked", imageRef: IMAGES.egressProxy.ref, critical: false, run: routeVisitorStep }] : [];
  // After every scanner: it tests again what they reported. Before the templates that change the target.
  const verify: PlannedStep[] = SCANNING.includes(profile) ? [{ tool: "verify", title: "Test again, by a second method, what the scanners reported", imageRef: IMAGES.katana.ref, critical: false, run: verifyStep }] : [];
  // The very last: it tells what the target sent while every step before it ran. Not in a retest, which runs too few of them to say that something is no longer sent.
  const traffic: PlannedStep[] = config.traffic ? [{ tool: "traffic", title: "Look at what the target itself sent while the scan ran", imageRef: IMAGES.capture.ref, critical: false, run: trafficStep }] : [];
  return [...anonymous(false), ...signedIn, ...access, ...exposure, headers, ...setup, ...payment, ...routeVisitor, ...writes, ...paymentFlow, ...sessions, ...recovery, ...anonymous(true), ...verify, ...templates, ...traffic];
}

/** The tools of the steps a retest keeps of a scan's plan. No crawl when it only reads the source. */
function retestTools(retest: NonNullable<ScanConfig["retest"]>): Set<string> {
  const run = [...retest.steps, ...(retest.also ?? [])];
  const crawl = run.some((tool) => !READS_THE_SOURCE.includes(tool));
  return new Set([...(crawl ? CRAWL : []), ...run, ...(retest.signIn?.length ? ["sign-in"] : [])]);
}

/** The steps of a scan as the scan page lists them, the proxy first. */
export function stepsFor(profile: Profile, config: Parameters<typeof planFor>[1] = {}): StepPlan[] {
  return [PROXY_STEP, ...planFor(profile, config).map(({ tool, title, imageRef, identity }) => ({ tool, title, imageRef, ...(identity ? { runsAs: identity.label } : {}) }))];
}

/** Every image a scan on this profile needs, each once. A retest needs those of its own steps only. */
export function imagesFor(profile: Profile, config: Pick<ScanConfig, "retest" | "traffic"> = {}): PinnedImage[] {
  const images = new Map<string, PinnedImage>([[IMAGES.egressProxy.key, IMAGES.egressProxy]]);
  const kept = config.retest ? retestTools(config.retest) : null;
  for (const tool of toolsFor(profile)) if (!kept || kept.has(tool.tool)) images.set(tool.image.key, tool.image);
  if (config.traffic && !kept) images.set(IMAGES.capture.key, IMAGES.capture);
  // The templates that change the target run in the image of nuclei, which a retest of them alone would not have.
  if (kept?.has("change-templates")) images.set(IMAGES.nuclei.key, IMAGES.nuclei);
  return [...images.values()];
}

/**
 * How the steps a scan was queued with relate to the ones this worker would run. They differ when the
 * dashboard and the worker are not the same version, and the times say which one is behind.
 *
 * "replan": the scan was queued before this worker started, so it waited through an update. The
 * worker runs it by its own plan. "outdated": it was queued after, so the dashboard was updated and
 * this worker was not. It must leave the scan for a newer one.
 */
export function comparePlans(queued: { tool: string }[], own: { tool: string }[], at: { queued: Date; workerStarted: Date }): "same" | "replan" | "outdated" {
  if (queued.length === own.length && own.every((step, i) => step.tool === queued[i]?.tool)) return "same";
  return at.queued < at.workerStarted ? "replan" : "outdated";
}
