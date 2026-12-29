import type { ScanSummary } from "@/db/schema";
import type { Outcome } from "@/lib/engine/access";
import type { Profile, ScanStatus, StepStatus } from "@/lib/engine/types";

/**
 * What a scan did not test, and why (ROADMAP.md, Phase 9). Pure: everything it says was kept by the
 * scan itself, in its steps, its summary and its access table, and nothing is worked out again.
 *
 * A report that lists only findings reads as "the rest is fine". This is the other half: every place
 * where the scan did not look, could not look or was told not to look, in groups with a reason, a
 * count and the first of them. A group is there only when the scan has something to say in it, except
 * the last one, which holds what no scan of this kind tests.
 */

export interface NotTestedGroup {
  id: string;
  title: string;
  /** What was not tested and why, in a sentence or two. */
  why: string;
  /** How many, where they can be counted. Null: it is one thing, or the scan kept no number. */
  count: number | null;
  /** The first of them. */
  items: string[];
  /** How many more there are than `items` holds. 0 where the group names none. */
  more: number;
}

export interface NotTestedInput {
  kind: "scan" | "retest";
  status: ScanStatus;
  profile: Profile | null;
  steps: { tool: string; identity: string | null; title: string; status: StepStatus; summary: string | null }[];
  summary: ScanSummary | null;
  identities: { label: string }[];
  /** The scan had a person's yes to attack requests as its identities. */
  activeSignedIn: boolean;
  /** The target was marked as holding only test data, and a person approved the changes of this scan. */
  disposable: boolean;
  approved: boolean;
  /** Level 3: the changes were approved for a test system outside Docker, where no containment was checked. */
  uncontained?: boolean;
  /** The tools that other profiles run and this one does not, by their titles. */
  notInProfile: string[];
  /** The access table of the scan. Empty: it made none. */
  access: { route: string; cells: { label: string; outcome: Outcome; detail: string }[] }[];
  /** Lines of the access step's log on what its table left out. */
  accessNotes: string[];
  /** The method and route of each request that the real-world floor held back and that is a finding. */
  held: string[];
  /** Findings of this scan that no second method tested, and all of them. */
  unverified: number;
  findings: number;
}

/** How many of a group a report shows. The count is never cut. */
export const SHOWN = 12;

const group = (id: string, title: string, why: string, all: string[], count: number | null = all.length): NotTestedGroup => ({ id, title, why, count, items: all.slice(0, SHOWN), more: all.length === 0 ? 0 : Math.max(0, (count ?? all.length) - Math.min(all.length, SHOWN)) });

/** A step says in its own sentence what it left: these are the words by which such a sentence is known. */
const SAYS_LESS = /\b(did not|could not|was not|were not|not everything|nothing could|refused|not run|not tested|not checked|not asked|not opened|not sent|not compared|not read|left out|not listed|is not reported|are not reported)\b/i;

/** The sentences of a step's summary. An address or a number with a point in it is no end of a sentence. */
export const sentencesOf = (summary: string): string[] => summary.split(/(?<=[.!?])\s+(?=[A-Z0-9"])/).map((one) => one.trim()).filter(Boolean);

const stepName = (step: { title: string; identity: string | null }) => step.title;

/** A reason of a cell without what differs from route to route: the code in brackets, a quoted word. */
export function reasonOf(detail: string): string {
  const plain = detail.replace(/\s*\(.*$/s, "").replace(/"[^"]*"/g, "a word that changes something").trim();
  return `${plain.replace(/[.\s]+$/, "")}.`;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

export function notTested(input: NotTestedInput): NotTestedGroup[] {
  const out: NotTestedGroup[] = [];
  const { summary, steps } = input;
  const egress = summary?.egress;

  // The scan itself.
  if (input.status === "failed" || input.status === "cancelled")
    out.push(group("scan-ended", input.status === "failed" ? "The scan failed" : "The scan was cancelled", "It ended before its last step. What the steps below did not run, it did not check, and a finding that is missing here was not shown to be gone.", [], null));

  // Steps that did not run, or stopped before their end.
  const notRun = steps.filter((step) => step.status === "skipped" || step.status === "queued" || step.status === "running");
  if (notRun.length > 0)
    out.push(group("steps-not-run", "Steps that did not run", "Each of these was in the plan of the scan and did not run. What it looks for was not looked for.", notRun.map((step) => `${stepName(step)}. ${step.summary ?? "It did not start."}`)));
  const failed = steps.filter((step) => step.status === "failed");
  if (failed.length > 0)
    out.push(group("steps-failed", "Steps that stopped before their end", "Each of these failed while the scan went on. What it had found until then is in the findings, and what it had not yet asked was not checked.", failed.map((step) => `${stepName(step)}. ${step.summary ?? "It gave no reason."}`)));

  // What the steps that ran say they left, in their own words.
  const said = steps.filter((step) => step.status === "done" && step.summary).flatMap((step) => sentencesOf(step.summary ?? "").filter((sentence) => SAYS_LESS.test(sentence)).map((sentence) => `${stepName(step)}: ${sentence}`));
  if (said.length > 0) out.push(group("steps-said", "What the steps say they left", "These steps ran to their end and say, in their own sentence, what they did not open, read or test.", said));

  // The profile.
  if (input.profile) {
    const methods = Object.entries(egress?.refusedMethods ?? {}).sort(([a], [b]) => a.localeCompare(b)).map(([method, n]) => `${plural(n, "request", "requests")} with ${method} refused by the proxy`);
    const sends = input.profile === "deep" ? "Deep sends GET, HEAD, OPTIONS and POST, and never PUT, DELETE or PATCH" : "This profile only reads: it sends GET, HEAD and OPTIONS";
    const left = input.profile === "deep" ? "What takes one of the other methods was not tested." : "A form that is sent, and everything else that takes a POST, PUT, DELETE or PATCH, was not tested by sending it.";
    out.push(group("profile", `What the ${input.profile === "recon" ? "Recon" : input.profile === "standard" ? "Standard" : "Deep"} profile does not do`, `${sends}. ${left}${input.notInProfile.length > 0 ? " The steps listed here belong to another profile and were not in the plan." : ""}`, [...input.notInProfile, ...methods], null));
  }

  // Signed in.
  if (input.identities.length === 0)
    out.push(group("signed-in", "Nothing behind a sign-in", "The scan had no identity, so it saw what a visitor sees. No page that needs a sign-in was tested, and nothing was compared between accounts.", [], null));
  else {
    const lines: string[] = [];
    if (input.identities.length === 1) lines.push("One identity: what one account can read of another account's records was not compared, because that takes two.");
    if (!input.activeSignedIn) lines.push(`Signed in as ${input.identities.map((one) => one.label).join(", ")}, the scan only read. No form was sent and no attack request was made as an identity.`);
    if (lines.length > 0) out.push(group("signed-in", "Signed in, the scan did less", "What an account can do, beyond what it can open, was not tested.", lines, null));
  }

  // Tests that change the target.
  if (input.uncontained)
    out.push(group("uncontained", "Whether anything left the test system", "The changes of this scan ran on a test system outside Docker, as a person declared it. Qaphela did not check its containment, so it does not know whether a test caused a message to a person or a call to another system. The recovery of a password and the templates that change a target did not run there: they run only in a checked container.", [], null));
  if (input.kind === "scan" && !(input.disposable && input.approved))
    out.push(group("changes", "No test that changes something", input.disposable ? "The target is marked as holding only test data, but nobody approved the changes of this scan. So the write tests, the recovery of a password and the payment checks did not run." : "The target is not marked as holding only test data. So no record was made, changed or deleted to test who may do that, no password was recovered and no payment was made.", [], null));

  // The source.
  const source = summary?.source;
  if (input.kind === "scan" && input.profile !== "recon") {
    if (!source || source.state === "none")
      out.push(group("source", "The source was not read", "The project has no source folder. So nothing was said about its packages, about secrets in its history or about mistakes in its code, and the routes of the source could not be held against what the crawl reached.", [], null));
    else if (source.state === "no-routes")
      out.push(group("source", "No routes were read from the source", "The source folder has no routes that Qaphela can read (it reads Next.js, Laravel and Yii 2). So a route that no page links to was not known and was not asked for.", [], null));
    else {
      if (source.tested && source.tested.routes > source.tested.asked)
        out.push(group("source-routes", "Routes of the source that no request went to", `The source names ${plural(source.tested.routes, "route", "routes")}, and a request of this scan went to ${source.tested.asked} of them. Nothing was asked of the others, so nothing is known about them from the running target. "Refused" means that the scan would not open it, because its source changes something when it is opened.`, (source.tested.never ?? []).map((one) => `${one.template}${one.refused ? " (refused)" : ""}`), source.tested.routes - source.tested.asked));
      const unread = [...(source.unreadFiles ?? []), ...(source.unfinished ?? []).map((place) => `${place} (more code than is followed)`), ...(source.packages?.unread ?? []).map((name) => `the package ${name}`)];
      if (unread.length > 0 || source.unread > 0)
        out.push(group("source-unread", "Parts of the source that were not read to the end", "What these do when a route is opened is not known. Where that could not be told, the route was treated as one that changes something and was not opened.", unread, Math.max(unread.length, source.unread)));
      const missed = [...(source.yii?.missedList ?? []), ...(source.laravel?.missedList ?? [])];
      const missedCount = (source.yii?.missed ?? 0) + (source.laravel?.missed ?? 0);
      if (missedCount > 0) out.push(group("source-missed", "Route definitions that were not understood", "These are named in the source and could not be turned into an address, so they were not asked for.", missed, missedCount));
      const elsewhere = (source.yii?.elsewhere ?? 0) + (source.laravel?.elsewhere ?? 0);
      if (elsewhere > 0) out.push(group("source-elsewhere", "Routes whose code is not in the repository", "Their code is in an installed package or in another place, so what they do was not read.", [], elsewhere));
    }
  }

  // The access table.
  if (input.access.length > 0) {
    const reasons = new Map<string, string[]>();
    for (const row of input.access) {
      const idle = row.cells.filter((cell) => cell.outcome === "untested");
      if (idle.length === 0) continue;
      const whole = idle.length === row.cells.length;
      for (const reason of new Set(idle.map((cell) => reasonOf(cell.detail)))) {
        const who = whole ? "" : ` (for ${idle.filter((cell) => reasonOf(cell.detail) === reason).map((cell) => cell.label).join(", ")})`;
        reasons.set(reason, [...(reasons.get(reason) ?? []), `${row.route}${who}`]);
      }
    }
    for (const [reason, routes] of [...reasons.entries()].sort((a, b) => b[1].length - a[1].length))
      out.push(group(`access-${out.length}`, `Not opened by the access comparison: ${reason.replace(/\.$/, "").replace(/^Not asked: (not opened: )?/, "").replace(/^./, (first) => first.toLowerCase())}`, "Who may open these routes was not compared. A name with an account after it was not opened for that account alone.", routes));
    if (input.accessNotes.length > 0) out.push(group("access-left-out", "Routes that are not in the access table", "The table has a limit, and the log of the step says what did not fit.", input.accessNotes, null));
  }

  // What the guard and the scope held back.
  if (egress?.guardedPaths?.length || egress?.guardedProbes)
    out.push(group("guarded", "Addresses that were not opened because of what they look like", `By its name or its link, each of these looks like it signs out or changes something, so no tool opened it.${egress.guardedProbes ? ` ${plural(egress.guardedProbes, "more was", "more were")} a scanner's own guess and not an address of the target.` : ""}`, egress.guardedPaths ?? [], egress.guardedPaths?.length ?? 0));
  if (input.held.length > 0)
    out.push(group("held", "Requests that were held back and need a test by hand", "Each is a form or a call of the target whose address says that it moves money, reaches a person or changes another system. Qaphela never sends such a request. Each is also a finding for information in the list.", input.held));
  if (egress && egress.budget && egress.budget.refused > 0)
    out.push(group("budget", "The request budget ran out", `The scan sent the ${egress.budget.limit} requests it may send to this target, and the proxy refused ${egress.budget.refused} more. What those would have asked was not checked.`, [], egress.budget.refused));
  if (egress && (egress.refusedHosts.length > 0 || egress.refusedPaths))
    out.push(group("scope", "Outside the scope", `Only the registered target is scanned. These sites are named by its pages and were not asked for anything${egress.refusedPaths ? `, and ${plural(egress.refusedPaths, "request", "requests")} to a path outside the scope of the target ${egress.refusedPaths === 1 ? "was" : "were"} refused` : ""}. A weakness of a script or a service that the target loads from there is not in this report.`, egress.refusedHosts));

  // Findings without a second method.
  if (input.unverified > 0)
    out.push(group("unverified", "Findings that no second method tested", `Of the ${plural(input.findings, "finding", "findings")}, ${input.unverified} ${input.unverified === 1 ? "says" : "say"} "not verified": one tool or one check reported it, and nothing tested it again. Such a finding can be wrong.`, [], input.unverified));

  out.push(group("never", "What a scan of this kind does not test", "Qaphela finds weak points of a web application and its source. It is not monitoring, not protection against malware or against floods of traffic, and not a backup, and this report does not say that the target complies with a standard.", NEVER, null));
  return out;
}

/** What no scan tests. A line leaves this list in the commit that builds the check for it. */
export const NEVER = [
  "Network services over UDP, on a port outside the list a scan asks, or on a host that is not the target's own; the version of a service, beyond what it names itself; and the traffic the target itself sends, except where the target is a container on an internal Docker network and is marked as disposable.",
  "Inside a container image of the project: Java archives, secrets and settings. Its packages are checked where the project names the image.",
  "The cloud account that the application runs in: who administers it, its keys, its storage and its logging (not built yet: Phase 8B).",
  "How much traffic the target withstands. Qaphela never floods a target.",
  "Whether passwords can be guessed. Qaphela does not guess them.",
  "A rule of the business that only a person knows, such as who may approve what, beyond the comparisons a scan makes between its test accounts.",
  "People and premises: phishing, a lost laptop, a door.",
  "Whether somebody is attacking the target now, and whether it was attacked before.",
];
