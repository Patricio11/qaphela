import type Docker from "dockerode";
import { type RunOptions, type RunResult, runContainer } from "@/lib/docker/run";
import type { ObservationDraft, Profile, SiteMapEntry } from "@/lib/engine/types";
import type { Scope } from "@/lib/scope";
import { METHOD_REFUSED, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import type { EgressProxy } from "./egress";
import type { PersistResult } from "./persist";
import { type ScanContext, StepError, type StepLogger, type StepOutcome } from "./steps";

/** What one scan carries from step to step. */
export interface ScanState {
  /** The site map so far. The crawl fills it; the scanners after it are pointed at it. */
  siteMap: SiteMapEntry[];
}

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
  network: string;
  proxy: EgressProxy;
  log: StepLogger;
  signal: AbortSignal;
  state: ScanState;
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

/** True when the proxy refused the request for its method, not for where it was going. */
export const isMethodRefusal = (entry: ProxyLogEntry): boolean => entry.decision === "deny" && entry.reason?.startsWith(METHOD_REFUSED) === true;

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
  const denied = entries.filter((e) => e.decision === "deny");
  const refused = denied.filter((e) => !isMethodRefusal(e));
  const methods = [...new Set(denied.filter(isMethodRefusal).map((e) => e.method))].sort();
  const hosts = new Set(refused.map((e) => `${e.host}:${e.port}`));
  return (
    (refused.length > 0 ? ` The proxy refused ${refused.length} request(s) to ${hosts.size} address(es) outside the scope.` : "") +
    (methods.length > 0 ? ` It refused ${denied.length - refused.length} request(s) for their method (${methods.join(", ")}), which this profile does not send.` : "")
  );
}

export function storedSentence(stored: PersistResult): string {
  return `${stored.observations} observation(s): ${stored.findingsNew} new finding(s), ${stored.findingsSeenBefore} seen before.`;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export { plural };
