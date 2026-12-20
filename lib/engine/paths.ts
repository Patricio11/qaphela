import { type Fact, type Facts, type LinkState, SEVERITIES, type Severity } from "./types";

/**
 * Attack paths (ROADMAP.md, Phase 5). Pure: no database and no network.
 *
 * A check declares what its finding gives an attacker and what it needs from one (`Facts`, on the
 * observation). Here the gain of one finding is joined to the need of another, and only when both are
 * about the very same thing: the same kind and the same value, as the checks saw it. Two findings that
 * are merely on one target, of one category or at addresses that look alike are never joined. No AI
 * decides a link, and nothing here guesses.
 *
 * No severity moves. A path is rated by the findings its proven links join, and by nothing else.
 */

/** What one observation declared, and who was asking when it was seen. Null: nobody was signed in. */
export interface Said {
  reader: string | null;
  facts: Facts;
}

/** A finding as the last scan that saw it reported it. */
export interface Reported<S extends Said = Said> {
  id: string;
  verified: boolean;
  /** The scan that saw it last. */
  scanId: string;
  /** What its observations of that scan declared. */
  said: S[];
  /** A later scan ran the check that reported it, and did not see it again. It may be repaired. */
  gone?: boolean;
  /** The scan that saw it last also saw it without signing in. Such a finding needs no session. */
  visitor?: boolean;
}

export interface Link {
  /** The finding that gives. */
  fromId: string;
  /** The finding that needs it. */
  toId: string;
  state: LinkState;
  fact: Fact;
  /** Why the two are joined and how sure that is, in a sentence. */
  about: string;
}

/** Shorter than this, a value is too likely to be the same by chance: order 12 and page 12. */
export const SHORTEST_VALUE = 8;

const BEST: Record<LinkState, number> = { proven: 0, supported: 1, unproven: 2 };
const same = (gain: Fact, need: Fact) => gain.kind === need.kind && gain.value.length >= SHORTEST_VALUE && gain.value === need.value;
const thing = (fact: Fact) => (fact.of ? `the identifier of a record (${fact.of})` : "the identifier of a record");
const name = (reader: string | null) => reader ?? "a visitor";
const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

/** The origin of a "script" or "session" fact, which is the first word of its value. */
const originIn = (fact: Fact) => fact.value.split(" ")[0] ?? fact.value;

/**
 * A link through a script that runs in the pages of an origin, or through a cookie that holds a
 * session. Nobody reads a record here, so the rule of the identifier does not fit: such a link is
 * proven only when a second method saw the one used for the other (`shown`), and a link through a
 * session is never proven, because no check takes a session from one browser to another.
 */
function judgeHeld(from: Reported, gave: Said, to: Reported, needed: Said, fact: Fact): Pick<Link, "state" | "about"> {
  const cookie = (fact.kind === "session" ? fact.of : needed.facts.gives?.find((one) => one.kind === "session")?.of) ?? "a cookie";
  const said = fact.kind === "script" ? `A script that an attacker gets into a page of ${originIn(fact)} can read the cookie ${cookie}, which is not kept from scripts` : `A script can read the cookie ${cookie} of ${originIn(fact)}, and the session of the next finding is held in that cookie`;
  if (from.gone || to.gone) {
    const which = from.gone && to.gone ? "either finding" : from.gone ? "the first finding" : "the second finding";
    return { state: "unproven", about: `${said}. The last scan that looked did not see ${which} again, so this path may be closed. It stays until the finding is closed or seen again.` };
  }
  if (!from.verified || !to.verified) {
    const which = !from.verified && !to.verified ? "Neither finding is" : !from.verified ? "The first finding is not" : "The second finding is not";
    return { state: "unproven", about: `${said}. ${which} verified, so this is a possibility and no more.` };
  }
  if (fact.kind === "session") return { state: "supported", about: `${said}. Both findings are verified. No check takes a session from one browser to another, so that the one is used for the other was not seen.` };
  // The browser that ran the script of the first finding wrote down which cookies it could read.
  const read = from.said.some((one) => (one.facts.shown ?? []).some((shown) => (needed.facts.gives ?? []).some((given) => given.kind === shown.kind && given.value === shown.value)));
  if (read && from.scanId === to.scanId) return { state: "proven", about: `A browser ran the script of the first finding in a page of ${originIn(fact)}, and that script read the cookie ${cookie}, in one scan. Only the name of the cookie was kept.` };
  return { state: "supported", about: `${said}. Both findings are verified${from.scanId === to.scanId ? "" : ", but not by the same scan"}. That a script in the page reads this cookie was not seen in a browser.` };
}

/** The sentence for a link whose finding the last scan that looked did not see again. */
const closed = (said: string, from: Reported, to: Reported) => {
  const which = from.gone && to.gone ? "either finding" : from.gone ? "the first finding" : "the second finding";
  return { state: "unproven" as const, about: `${said}. The last scan that looked did not see ${which} again, so this path may be closed. It stays until the finding is closed or seen again.` };
};

/**
 * A link through being signed in: a session that can be made up, or the cookie of a session that a
 * script can read, leads to a finding that only somebody who was signed in saw. It is never proven:
 * no check carries a session to the next finding, and none may without a person's yes.
 */
function judgeRole(from: Reported, gave: Said, to: Reported, needed: Said, fact: Fact): Pick<Link, "state" | "about"> {
  const cookie = gave.facts.gives?.find((one) => one.kind === "session")?.of;
  const how = cookie ? `The cookie ${cookie} holds a signed-in session of ${originIn(fact)}` : `Whoever makes up a session is signed in at ${originIn(fact)}`;
  const said = `${how}, and the next finding was seen only by somebody who was signed in (${name(needed.reader)})`;
  if (from.gone || to.gone) return closed(said, from, to);
  if (!from.verified || !to.verified) {
    const which = !from.verified && !to.verified ? "Neither finding is" : !from.verified ? "The first finding is not" : "The second finding is not";
    return { state: "unproven", about: `${said}. ${which} verified, so this is a possibility and no more.` };
  }
  return { state: "supported", about: `${said}. Both findings are verified. No check used such a session at the next finding, so that the one opens the other was not seen.` };
}

/**
 * A link whose join a second method can see for itself, while the finding it leads to may have no
 * second method at all: a key in the source, a fault that the API test found.
 *
 *   source    the `.git` folder that the site hands out leads to what is in the source. Seen: the
 *             verification stage compared a commit of the folder with the source (`shown`).
 *   address   a specification that is handed out names the address of the next finding. Seen
 *             always: only the stage declares it, after it read the file in that scan.
 *
 * Proven: the join was seen in one scan and both findings are verified. Supported: one of the two.
 */
function judgeSeen(from: Reported, to: Reported, fact: Fact): Pick<Link, "state" | "about"> {
  const source = fact.kind === "source";
  const said = source ? "The .git folder that the site hands out is a copy of its source, and the next finding is in the source that was scanned" : `The specification that the site hands out names ${fact.of ?? fact.value}, where the next finding is, and no page of the site leads there`;
  if (from.gone || to.gone) return closed(said, from, to);
  const once = from.scanId === to.scanId;
  const seen = once && (source ? from.said.some((one) => (one.facts.shown ?? []).some((shown) => shown.kind === "source" && shown.value === fact.value)) : true);
  const join = source
    ? seen
      ? "The repository that the site hands out holds a commit of the source that was scanned, and one of its objects was fetched, in one scan"
      : `That the repository that is handed out is the source that was scanned was not shown${once ? "" : ": the two were not seen by the same scan"}`
    : seen
      ? "The file was read in the scan that found the next finding, and the scan knew the address from nowhere else"
      : "The two were not seen by the same scan";
  // A join that was seen was read from the site by the stage itself, so the first finding is so, whatever it says of itself.
  if (!seen && !from.verified) return { state: "unproven", about: `${said}. The first finding is not verified, so this is a possibility and no more.` };
  if (seen && to.verified) return { state: "proven", about: `${said}. ${join}. The next finding is verified.` };
  if (seen) return { state: "supported", about: `${said}. ${join}. The next finding itself is not verified: no second method looked at it.` };
  if (to.verified) return { state: "supported", about: `${said}. Both findings are verified. ${join}.` };
  return { state: "unproven", about: `${said}. ${join}, and the next finding is not verified.` };
}

function judge(from: Reported, gave: Said, to: Reported, needed: Said, fact: Fact): Pick<Link, "state" | "about"> {
  if (fact.kind === "role") return judgeRole(from, gave, to, needed, fact);
  if (fact.kind === "source" || fact.kind === "address") return judgeSeen(from, to, fact);
  if (fact.kind !== "identifier") return judgeHeld(from, gave, to, needed, fact);
  const handed = `${capital(name(gave.reader))} was handed ${thing(fact)}`;
  if (from.gone || to.gone) {
    const which = from.gone && to.gone ? "either finding" : from.gone ? "the finding that gives it" : "the finding that uses it";
    return { state: "unproven", about: `${handed}, and the same one opened the next record. The last scan that looked did not see ${which} again, so this path may be closed. It stays until the finding is closed or seen again.` };
  }
  if (!from.verified || !to.verified) {
    const which = !from.verified && !to.verified ? "Neither finding is" : !from.verified ? "The finding that gives it is not" : "The finding that uses it is not";
    return { state: "unproven", about: `${handed}, and the same one is named where the next record opens. ${which} verified, so this is a possibility and no more.` };
  }
  if (from.scanId !== to.scanId) return { state: "supported", about: `${handed}, and the same one opened the next record. Both findings are verified, but not by the same scan, so the one was not seen being used for the other.` };
  // What a visitor is handed, everybody has.
  if (gave.reader !== null && gave.reader !== needed.reader) {
    return { state: "supported", about: `${handed}, and ${name(needed.reader)} used the same one. Both findings are verified. That ${name(gave.reader)} can use it too was not tested.` };
  }
  const user = gave.reader === needed.reader ? "used the same one" : `${name(needed.reader)} used the same one`;
  return { state: "proven", about: `${handed} and ${user} in the next step, in one scan. Nothing else was needed.` };
}

/** A visitor first, then by name: so the same two observations are chosen every time. */
const inOrder = <S extends Said>(said: readonly S[]) => [...said].sort((a, b) => (a.reader ?? "").localeCompare(b.reader ?? ""));

/**
 * The two observations that join one finding to another: the surest pair that anything they declared
 * supports, and of several as sure the first by the readers' names. The link's sentence is about
 * these two, so they are what a page shows beside it. Null: nothing joins them.
 */
export function witness<S extends Said>(from: Reported<S>, to: Reported<S>): (Pick<Link, "state" | "about" | "fact"> & { gave: S; needed: S }) | null {
  if (from.id === to.id) return null;
  let best: ReturnType<typeof witness<S>> = null;
  for (const gave of inOrder(from.said)) {
    for (const gain of gave.facts.gives ?? []) {
      for (const needed of inOrder(to.said)) {
        for (const need of needed.facts.needs ?? []) {
          if (!same(gain, need)) continue;
          // What a visitor saw too needs no session.
          if (need.kind === "role" && to.visitor) continue;
          const judged = judge(from, gave, to, needed, gain);
          if (!best || BEST[judged.state] < BEST[best.state]) best = { ...judged, fact: gain, gave, needed };
        }
      }
    }
  }
  return best;
}

/**
 * Which finding leads to which. One link for a pair at most: the surest one that anything they
 * declared supports. A finding never leads to itself.
 */
export function joinFindings(findings: readonly Reported[]): Link[] {
  const sorted = [...findings].sort((a, b) => a.id.localeCompare(b.id));
  return sorted.flatMap((from) =>
    sorted.flatMap((to) => {
      const joined = witness(from, to);
      return joined ? [{ fromId: from.id, toId: to.id, state: joined.state, fact: joined.fact, about: joined.about }] : [];
    }),
  );
}

/** As much of a link as a path is made of. */
export type Joined = Pick<Link, "fromId" | "toId" | "state">;

export interface Path<L extends Joined = Link> {
  /** The findings, in the order an attacker would use them. */
  steps: string[];
  /** One link between each two steps. */
  links: L[];
}

export const MOST_PATHS = 50;
export const MOST_STEPS = 6;

/**
 * The links as paths, each as long as it goes. A path starts at a finding that nothing leads to, and
 * never visits a finding twice. The surest and longest first.
 */
export function pathsOf<L extends Joined>(links: readonly L[]): Path<L>[] {
  const out = new Map<string, L[]>();
  for (const link of [...links].sort((a, b) => a.toId.localeCompare(b.toId))) out.set(link.fromId, [...(out.get(link.fromId) ?? []), link]);
  const reached = new Set(links.map((link) => link.toId));
  const all = [...new Set(links.flatMap((link) => [link.fromId, link.toId]))].sort();
  const from = all.filter((id) => !reached.has(id));
  // Only circles: every finding in them is led to, so start at each.
  const starts = from.length > 0 ? from : all;
  const paths: Path<L>[] = [];
  const walk = (steps: string[], used: L[]): void => {
    const next = steps.length < MOST_STEPS ? (out.get(steps.at(-1) ?? "") ?? []).filter((link) => !steps.includes(link.toId)) : [];
    if (next.length === 0) {
      if (used.length > 0) paths.push({ steps, links: used });
      return;
    }
    for (const link of next) walk([...steps, link.toId], [...used, link]);
  };
  for (const start of starts) walk([start], []);
  const proven = (path: Path<L>) => path.links.filter((link) => link.state === "proven").length;
  return paths.sort((a, b) => proven(b) - proven(a) || b.steps.length - a.steps.length || a.steps.join(" ").localeCompare(b.steps.join(" "))).slice(0, MOST_PATHS);
}

/**
 * How a path is rated: the highest severity among the findings that its proven links join. A link
 * that is not proven adds nothing, and a path without a proven link has no rating. No score is made
 * up for a path, and no finding's own severity changes.
 */
export function ratePath(path: Path<Joined>, severityOf: (id: string) => Severity | undefined): Severity | null {
  const joined = path.links.filter((link) => link.state === "proven").flatMap((link) => [severityOf(link.fromId), severityOf(link.toId)]);
  const ranks = joined.flatMap((severity) => (severity === undefined ? [] : [SEVERITIES.indexOf(severity)]));
  return ranks.length === 0 ? null : (SEVERITIES[Math.max(...ranks)] ?? null);
}
