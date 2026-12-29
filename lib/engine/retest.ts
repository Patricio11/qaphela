/**
 * A retest: the checks that reported one finding are run again, without a whole scan. Pure.
 *
 * A retest crawls the target as a visitor, starting from the front page and from the address of the
 * finding, and then runs only the steps that reported the finding. Where the finding was seen signed
 * in, it signs in as the same people and crawls as each. Where only steps that read the source
 * reported it, nothing is sent to the target at all. It is a run of its own kind: it is in no
 * comparison of scans and in no count of them.
 *
 * It says one of three things, the same way the comparison of scans does (`diff.ts`): the finding was
 * seen again, it was looked for and not seen, or it was not looked for, with the reason. It changes
 * no status but one: a finding that a person had marked fixed and that is seen again is opened again,
 * as a scan does it.
 */
import { SECOND_LOOK, type ScanSeen, type Sighting, whyNotLooked } from "./diff";
import type { FindingLocation } from "./types";

/**
 * The steps a retest can run alone. Each runs whole, the way a scan of the target's profile runs it:
 * a retest of one finding of such a step looks for every finding of that step. None is run narrowly,
 * on one rule or one template: it would stop seeing its other findings, and "this step ran and did
 * not see it" would no longer mean what it means for a scan.
 *
 * So ZAP on the Deep profile runs its active scan in a retest too. That is said before the retest
 * is started (`sayRetest`), and the request budget of the target holds for it.
 *
 * The API test (`schemathesis`) looks for its specification again and sends its generated GET
 * requests. The out-of-band probe (`oob`) is a step of the Deep profile alone, so it is run again only
 * for a target that is on Deep, whose owner agreed to crafted requests when the target was put there.
 *
 * Not here, and why:
 *   writes, recovery,       they change the target. They are run again too, but only with a person's
 *   change-templates,       yes for that one retest (`CHANGES_THE_TARGET`).
 *   payment-flow
 *   traffic                 it tells what the target sent while every step of a scan ran. A retest runs
 *                           too few of them to say that something is no longer sent.
 *   verify                  it tests again what the scanners of the same scan reported, and reports
 *                           nothing by itself.
 */
export const RETESTED_ALONE = ["access", "config", "exposure", "gitleaks", "gitleaks-scripts", "headers", "httpx", "network", "nuclei", "oob", "opengrep", "osv-scanner", "payment-pages", "route-visitor", "routes", "schemathesis", "session", "testssl", "trivy", "trivy-image", "zap"];

/**
 * The steps that change the target: the write tests, the recovery check, the payment checks and the
 * reviewed templates that make or change something. The payment checks run whole, as every step does:
 * the honest payment first, and then every case, so a retest of one payment finding looks for all of them. A retest runs them under every rule a scan runs them under: a target
 * marked as disposable, a container whose containment was verified, what a person confirmed for the
 * step, and that person's yes for this one retest, bound to what was shown. The worker checks all of
 * it again before the first change. Without the yes nothing is queued: a retest of these has no half
 * that only reads.
 */
export const CHANGES_THE_TARGET = ["change-templates", "payment-flow", "recovery", "writes"];

/** The steps that read the source folder, or the container images of the project, and send nothing to the target. A retest of these alone has no crawl. */
export const READS_THE_SOURCE = ["gitleaks", "opengrep", "osv-scanner", "routes", "syft", "trivy", "trivy-image"];

/**
 * A step that is run too, because the step in front works from what it leaves: OSV-Scanner rates a
 * vulnerability no lower than Trivy did, and the session step tests the second step of a sign-in on
 * the pages where the access step saw the account's own text.
 */
export const RUNS_WITH: Readonly<Record<string, readonly string[]>> = { "osv-scanner": ["trivy"], session: ["access"] };

/**
 * The steps that compare people with each other. For these a retest signs in as everybody a scan signs in as.
 * The payment checks are among them: they buy as one identity and ask for that order as another, and their
 * findings name neither, so only the settings of the target say who has to be signed in.
 */
export const COMPARES_PEOPLE = ["access", "payment-flow", "session", "writes"];

const list = (words: string[]): string => (words.length <= 1 ? (words[0] ?? "") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`);
const each = (words: Iterable<string>): string[] => [...new Set(words)].sort();

export type RetestPlan =
  | {
      ok: true;
      /** The steps that reported the finding. */
      steps: string[];
      /** The steps that are run too, because one of `steps` works from what they leave. */
      also: string[];
      /** The labels of the identities it signs in as. Empty: it asks as a visitor only. */
      signIn: string[];
      /** False: only the source is read, and nothing is sent to the target. */
      crawl: boolean;
      /** The steps of `steps` that change the target. Not empty: the retest needs a person's yes before it is queued. */
      changes: string[];
    }
  | { ok: false; why: string };

/**
 * Which steps a retest of a finding runs, from what reported it in the last scan that saw it.
 * `planned`: the steps a scan of the target runs today, with its identities. `identities`: the labels
 * of the identities a scan of the target signs in as today. All of the steps that reported the finding
 * are run, signed in as everybody who saw it, or none: a retest that ran half could not say "not seen".
 */
export function planRetest(reported: Sighting[], planned: string[], identities: string[] = []): RetestPlan {
  const own = reported.filter((one) => one.step !== SECOND_LOOK);
  if (own.length === 0 || own.some((one) => one.step === null)) return { ok: false, why: "Which step reported this finding is not known any more, so nothing can be run again for it. A scan of the target looks for it." };
  const steps = each(own.map((one) => one.step as string));
  const cannot = steps.filter((step) => !RETESTED_ALONE.includes(step) && !CHANGES_THE_TARGET.includes(step));
  if (cannot.length > 0) return { ok: false, why: `The step${cannot.length === 1 ? "" : "s"} ${list(cannot)} reported this finding, and ${cannot.length === 1 ? "it" : "they"} cannot be run alone yet. A scan of the target looks for it.` };
  const also = each(steps.flatMap((step) => RUNS_WITH[step] ?? [])).filter((step) => !steps.includes(step));
  const run = [...steps, ...also];

  const people = each(own.flatMap((one) => (one.identity === null ? [] : [one.identity])));
  const gone = people.filter((label) => !identities.includes(label));
  if (gone.length > 0) return { ok: false, why: `This finding was seen signed in as ${list(people)}, and a scan of the target no longer signs in as ${list(gone)}. Add the ${gone.length === 1 ? "identity" : "identities"} to the target again, or switch ${gone.length === 1 ? "it" : "them"} on, to test it again.` };
  const comparing = run.filter((step) => COMPARES_PEOPLE.includes(step));
  if (comparing.length > 0 && identities.length === 0) return { ok: false, why: `The step${comparing.length === 1 ? "" : "s"} ${list(comparing)} need${comparing.length === 1 ? "s" : ""} somebody to sign in as, and the target has no identity that is switched on.` };
  // The steps that compare people need everybody. Any other step needs the people who saw the finding.
  const signIn = comparing.length > 0 ? each(identities) : people;

  // A step that changes the target is planned only while the target is disposable and has what the step works with.
  const unset = steps.filter((step) => CHANGES_THE_TARGET.includes(step) && !planned.includes(step));
  if (unset.length > 0) return { ok: false, why: `The step${unset.length === 1 ? "" : "s"} ${list(unset)} reported this finding, and a scan of the target no longer runs ${unset.length === 1 ? "it" : "them"}: the target is not marked as disposable any more, or what the step${unset.length === 1 ? " works" : "s work"} with was removed.` };
  const missing = run.filter((step) => !planned.includes(step));
  if (missing.length > 0) return { ok: false, why: `The profile of the target no longer runs the step${missing.length === 1 ? "" : "s"} ${list(missing)}, which ${steps.some((step) => missing.includes(step)) ? "reported this finding" : `the step${steps.length === 1 ? "" : "s"} ${list(steps)} need${steps.length === 1 ? "s" : ""}`}.` };
  return { ok: true, steps, also, signIn, crawl: run.some((step) => !READS_THE_SOURCE.includes(step)), changes: steps.filter((step) => CHANGES_THE_TARGET.includes(step)) };
}

/**
 * What a retest will do, as sentences for the page of the finding, before it is started. `profile`:
 * the profile of the target, which decides how each step runs.
 */
export function sayRetest(plan: Extract<RetestPlan, { ok: true }>, profile: string): string[] {
  const named = `the step${plan.steps.length === 1 ? "" : "s"} ${list(plan.steps)}`;
  const lines = [
    plan.crawl
      ? `It crawls the target, starting also from the address of this finding, ${plan.signIn.length > 0 ? `signs in as ${list(plan.signIn)} and crawls as ${plan.signIn.length === 1 ? "that account" : "each of them"}, ` : ""}and runs ${named}.`
      : `It reads the ${plan.steps.every((step) => step === "trivy-image") ? "container images" : "source folder"} of the project again and runs ${named}. Nothing is sent to the target, and the target does not have to answer.`,
  ];
  for (const step of plan.steps) {
    const needed = (RUNS_WITH[step] ?? []).filter((one) => plan.also.includes(one));
    if (needed.length > 0) lines.push(`The step${needed.length === 1 ? "" : "s"} ${list(needed)} ${needed.length === 1 ? "runs" : "run"} too, because ${step} works from what ${needed.length === 1 ? "it leaves" : "they leave"}.`);
  }
  const run = [...plan.steps, ...plan.also];
  if (run.includes("zap") && profile === "deep") lines.push("On the Deep profile ZAP runs its active scan too, as in a scan: it sends crafted requests and can take a quarter of an hour or longer.");
  if (run.includes("nuclei") && profile === "deep") lines.push("On the Deep profile nuclei runs every reviewed template, as in a scan.");
  if (run.includes("schemathesis")) lines.push("The API test looks for the specification of the API again and sends generated GET requests for up to a minute, as in a scan.");
  if (run.includes("oob")) lines.push("The out-of-band probe asks the target to fetch an address of a listener on this machine, for every parameter that takes an address, as in a Deep scan.");
  if (run.includes("session")) lines.push("The session test signs each account out and in again, as in a scan.");
  if (run.includes("writes")) lines.push("The write tests make test records on the target, try to read, change and delete them as the others, and remove them at the end, as in a scan.");
  if (run.includes("payment-flow")) lines.push("The payment checks run whole, as in a scan: an honest payment at the stand-in provider with the test card first, and then every case that is set up, not only the one of this finding. The orders, payments, refunds and vouchers they make stay on the target and in the stand-in.");
  if (run.includes("recovery")) lines.push("The recovery check resets the password of the throwaway account, as in a scan.");
  if (run.includes("change-templates")) lines.push("The reviewed templates that change the target run again. On a target that has the flaw they make something new, or change or delete what is there, and Qaphela does not undo that.");
  if (plan.changes.length > 0) lines.push("It changes the target, so it asks for your approval first, as a scan does. The worker checks the containment again before anything is changed.");
  return lines;
}

/**
 * The address a retest also starts its crawl from: the place of the finding, when it is an address
 * that is read with GET. Null: the crawl starts from the front page alone.
 */
export function retestSeed(location: FindingLocation): string | null {
  if (location.kind !== "url" || (location.method !== undefined && location.method.toUpperCase() !== "GET")) return null;
  try {
    const url = new URL(location.value);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    url.hash = "";
    return url.toString();
  } catch {
    return null;
  }
}

export type RetestResult = "running" | "seen" | "not-seen" | "not-looked" | "stopped";

export interface RetestOutcome {
  result: RetestResult;
  /** One sentence for the page of the finding. */
  text: string;
}

/**
 * What a retest says of its finding. `reported`: the sightings of the last run before it that saw
 * the finding, and `then` what the steps of that run asked for. `retest`: what the retest saw.
 */
export function retestOutcome(input: { status: "queued" | "running" | "done" | "failed" | "cancelled"; findingId: string; reported: Sighting[]; then: ScanSeen["asked"]; retest: ScanSeen; place: string | null }): RetestOutcome {
  if (input.status === "queued" || input.status === "running") return { result: "running", text: "The retest is running." };
  if (input.retest.sightings.some((one) => one.findingId === input.findingId)) return { result: "seen", text: "Seen again: the finding is still there." };
  const why = whyNotLooked(input.reported, input.retest, input.place === null ? undefined : { place: input.place, then: input.then });
  if (why !== null) {
    const how = input.status === "done" ? "" : input.status === "cancelled" ? " The retest was cancelled." : " The retest did not finish.";
    return { result: input.status === "done" ? "not-looked" : "stopped", text: `${why.replace(/This scan/g, "The retest").replace(/this scan/g, "the retest")}${how} It says nothing about the finding.` };
  }
  return { result: "not-seen", text: "Looked for and not seen. Whether it is fixed is for a person to say." };
}
