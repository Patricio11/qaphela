import type Docker from "dockerode";
import type { IdentityRef, PackRun, PaymentRun, ScanConfig } from "@/db/schema";
import { type RunOptions, type RunResult, runContainer } from "@/lib/docker/run";
import type { Reached } from "@/lib/engine/access";
import type { ImportIndex } from "@/lib/engine/imports";
import type { TrafficCapture } from "./traffic";
import type { KevList } from "@/lib/engine/kev";
import type { RoleReport } from "@/lib/engine/roles";
import type { PickedPack } from "@/lib/engine/stack";
import type { ObservationDraft, Profile, Severity, SiteMapEntry } from "@/lib/engine/types";
import type { WriteRow } from "@/lib/engine/write-tests";
import type { ChangeTemplate } from "@/lib/runners/nuclei-reviewed";
import type { Seen } from "@/lib/runners/nuclei-technology";
import type { Scope } from "@/lib/scope";
import { BUDGET_REFUSED, GUARD_REFUSED, HOST_REFUSED, METHOD_REFUSED, type ProxyLogEntry, ROUTE_REFUSED, SESSION_LOST, WRITE_REFUSED } from "@/scanner-images/egress-proxy/proxy";
import type { PaymentFacts, PaymentFlowConfig } from "@/scanner-images/egress-proxy/payment-rules";
import type { WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import type { RecoveryConfig, RecoveryFacts } from "@/scanner-images/egress-proxy/recovery-rules";
import type { EgressProxy } from "./egress";
import type { PersistResult } from "./persist";
import type { SourceReading } from "./source-routes";
import { type ScanContext, StepError, type StepLogger, type StepOutcome, StepSkip } from "./steps";

/** What one scan carries from step to step. */
export interface ScanState {
  /** The site map so far. The crawl fills it; the scanners after it are pointed at it. */
  siteMap: SiteMapEntry[];
  /** For a retest: the address of its finding. The crawl starts there too, and a check may ask there again. Absent: a scan. */
  again?: string;
  /** The proxy address of each identity that is signed in, by identity id. */
  sessions: Map<string, string>;
  /** What answered whom during the crawls. Held in memory for the access step, before it is cleaned for storage, and never logged. */
  reached: Reached[];
  /** Addresses that came from a recording and not from a link. Nobody knows whose session it was. */
  imported: Set<string>;
  /** What the browser crawl, which starts from the front page alone, came to by itself: "identity address". An address can be in both. */
  linked: Set<string>;
  /** What the application says about the role of each identity, by identity id. Filled by the first step that needs it. */
  roles: Map<string, RoleReport>;
  /** Where the access step saw each account's own private text. Never logged. */
  holding: { owner: string; url: string; texts: string[] }[];
  /** The confirmed recipes the proxy was started with, or why it was started without any. */
  writes: { recipes: WriteRecipe[]; refused: string | null };
  recoveryCheck: { recovery: RecoveryConfig | null; refused: string | null };
  /** The settings of the payment checks as they were approved, or why they may not run. Never a secret of the stand-in. */
  paymentFlow: { config: PaymentFlowConfig | null; refused: string | null };
  /** The nuclei templates that may change the target, as they were approved, or why none may. */
  changeTemplates: { templates: ChangeTemplate[]; refused: string | null };
  /** Look again whether the target is still contained, the way it was approved. Why nothing more may be changed, or null. */
  stillContained: () => Promise<string | null>;
  /** CISA's catalogue of known exploited vulnerabilities, asked for by the first step that names a CVE. Null: it could not be had. */
  kev?: Promise<KevList | null>;
  /** When the file of EPSS scores was fetched, once for the scan. Null: there is none. */
  epss?: Promise<string | null>;
  /** What the files of the source import, read once by the first step that needs it. */
  imports?: Promise<ImportIndex>;
  /** How an earlier step of this scan rated each known vulnerability of a package, by fingerprint. */
  rated?: Map<string, { severity: Severity; reason: string }>;
  /** The project's source folder on this computer. Absent: it has none. */
  repoPath?: string;
  /** The container images that the project names. */
  images?: string[];
  /** The routes of the project's source, read once when the scan started. Absent: the project has no source folder. */
  source?: SourceReading;
  /** What the write tests and the recovery check found, for the scan's summary. */
  writeTests?: WriteRow[];
  recovery?: RecoveryFacts;
  /** What the payment checks came to, for the scan's summary. */
  paymentFacts?: PaymentFacts;
  /** What httpx saw of the target's technology. The nuclei step chooses its templates by it and by the site map. Absent: nothing is known. */
  seen?: { technologies: string[]; headers: Record<string, string> };
  /** The framework packs that the source rules ran with, and why each was picked. Absent: the step did not run. */
  packs?: PackRun[];
  /** The payment pages of the target with their scripts, where the step for them ran. */
  payment?: PaymentRun;
  /** What reads the traffic of the target, or why nothing does. Absent: this scan does not read it. */
  traffic?: TrafficCapture | { refused: string };
  /** The packs that fit this scan, worked out once by the first step that asks (lib/scan/stack.ts). */
  stack?: Promise<PickedPack[]>;
}

/**
 * What the scan has seen of the target's technology so far: what httpx named, and the addresses the crawl came to.
 * Null before httpx ran. The nuclei step reads the crawl through this and only for signs of a product. It asks at
 * none of the crawl's places, so in the comparison of scans it stays a step with a list of its own (lib/engine/diff.ts).
 */
export const signsSeen = (state: ScanState): Seen | null => (state.seen ? { ...state.seen, urls: state.siteMap.map((entry) => entry.url) } : null);

/** Everything a tool step is given. A step reaches the target only through `proxy`, on `network`. */
export interface ToolEnv {
  ctx: ScanContext;
  docker: Docker;
  scanId: string;
  projectId: string;
  targetId: string;
  stepId: string;
  baseUrl: string;
  scope: Scope;
  profile: Profile;
  /** The nuclei templates that were allowed when the scan was queued. */
  probes?: ScanConfig["probes"];
  network: string;
  proxy: EgressProxy;
  log: StepLogger;
  signal: AbortSignal;
  state: ScanState;
  /** Set on the steps that run signed in. */
  identity?: IdentityRef;
  /** For a step that sends nothing: the places it looked at, for the comparison with other scans. Without it, the places are those the proxy saw. */
  looked(places: string[]): void;
  /** Store observations for this step. */
  store(drafts: ObservationDraft[]): Promise<PersistResult>;
}

export type ToolStep = (env: ToolEnv) => Promise<StepOutcome<void>>;

/** Run a tool container for this step: on the scan network, logging to the step, stopped on cancel. */
export async function runTool(env: ToolEnv, options: Omit<RunOptions, "scanId" | "network" | "signal" | "onLog">): Promise<RunResult> {
  const result = await runContainer({ ...options, scanId: env.scanId, network: env.network, signal: env.signal, onLog: env.log.sink }, env.docker);
  if (env.signal.aborted) throw new StepError("Cancelled.");
  return result;
}

/** A position in the proxy log, to read later what a step caused. */
export const egressMark = (env: ToolEnv): number => env.proxy.entries.length;

/** The proxy's lines are read from its output stream, so give the last ones a moment to arrive. */
export async function egressSince(env: ToolEnv, mark: number): Promise<ProxyLogEntry[]> {
  await new Promise((resolve) => setTimeout(resolve, 400));
  return env.proxy.entries.slice(mark);
}

/**
 * Why the proxy refused a request. Only "address" means the request was going somewhere that is not
 * the target; the others were going to the target and were stopped for what they were.
 */
export type RefusalKind = "address" | "path" | "method" | "host-header" | "override" | "signed-in" | "session" | "unsendable" | "write" | "budget";

export function refusalKind(entry: ProxyLogEntry): RefusalKind | null {
  if (entry.decision !== "deny") return null;
  const reason = entry.reason ?? "";
  if (reason.startsWith(BUDGET_REFUSED)) return "budget";
  if (reason.startsWith(WRITE_REFUSED)) return "write";
  if (reason.startsWith(METHOD_REFUSED)) return "method";
  if (reason.startsWith(HOST_REFUSED)) return "host-header";
  if (reason.startsWith(ROUTE_REFUSED)) return "override";
  if (reason.startsWith(GUARD_REFUSED)) return "signed-in";
  if (reason === SESSION_LOST) return "session";
  if (/^(path|encoded path|malformed path)/.test(reason)) return "path";
  if (/^(cannot be sent|TLS with the tool|the tunnel carries|absolute URL)/.test(reason)) return "unsendable";
  return "address";
}

/**
 * The same step, signed in: its requests go to the identity's own proxy port. Skips when the
 * sign-in did not work, and fails when the session has ended since, so a step never reports what a
 * signed-out visitor saw as what the identity saw.
 */
export async function signedIn(env: ToolEnv): Promise<ToolEnv> {
  const { identity } = env;
  if (!identity) return env;
  const proxyUrl = env.state.sessions.get(identity.id);
  if (!proxyUrl) throw new StepSkip(`Not run: ${identity.label} is not signed in.`);
  if (!(await env.proxy.verify(identity.id))) {
    env.state.sessions.delete(identity.id);
    throw new StepError(`${identity.label}'s session has ended and could not be renewed.`);
  }
  return { ...env, proxy: { ...env.proxy, proxyUrl } };
}

/** True when at least one request reached the target and got a response from it, not from the proxy. */
export function upstreamAnswered(entries: ProxyLogEntry[]): boolean {
  return entries.some((e) => e.decision === "allow" && e.reason === undefined);
}

/**
 * True when the target was answering and then stopped: the last forwarded requests all failed to
 * reach it. A scan must not carry on against a target that has gone down, least of all if the
 * scan is why.
 */
export function targetWentQuiet(entries: ProxyLogEntry[], window = 10): boolean {
  const forwarded = entries.filter((e) => e.decision === "allow");
  if (forwarded.length < window) return false;
  // A timeout is a slow answer, not a target that is down. Only failed connections count.
  return forwarded.slice(-window).every((e) => e.reason?.startsWith("upstream error") === true);
}

export function refusedSentence(entries: ProxyLogEntry[]): string {
  const of = (kind: RefusalKind) => entries.filter((e) => refusalKind(e) === kind);
  const refused = of("address");
  const hosts = new Set(refused.map((e) => `${e.host}:${e.port}`));
  const paths = of("path").length;
  const method = of("method");
  const hostHeader = of("host-header").length;
  const overrides = of("override").length;
  const guarded = new Set(of("signed-in").map((e) => e.path)).size;
  const lost = of("session").length;
  const held = of("write").length;
  const over = of("budget").length;
  return (
    (refused.length > 0 ? ` The proxy refused ${refused.length} request(s) to ${hosts.size} address(es) outside the scope.` : "") +
    (paths > 0 ? ` It refused ${paths} request(s) to paths outside the scope.` : "") +
    (method.length > 0 ? ` It refused ${method.length} request(s) for their method (${[...new Set(method.map((e) => e.method))].sort().join(", ")}), which ${method.some((e) => e.identity) ? "a signed-in step" : "this profile"} does not send.` : "") +
    (hostHeader > 0 ? ` It refused ${hostHeader} request(s) whose Host header names another site.` : "") +
    (overrides > 0 ? ` It refused ${overrides} request(s) in which a header, the query or the body asked for another method, path or site, or that could not be checked for it.` : "") +
    (guarded > 0 ? ` It did not open ${guarded} address(es) that look like they sign out or change something.` : "") +
    (held > 0 ? ` It held back ${held} request(s) that could change something and could not be written down first.` : "") +
    (over > 0 ? ` It refused ${over} request(s) because the scan had sent as many as it may send to this target.` : "") +
    (lost > 0 ? ` The session was lost during this step: ${lost} request(s) were not sent.` : "")
  );
}

export function storedSentence(stored: PersistResult): string {
  return `${stored.observations} observation(s): ${stored.findingsNew} new finding(s), ${stored.findingsSeenBefore} seen before.`;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export { plural };
