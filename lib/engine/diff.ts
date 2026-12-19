/**
 * One scan compared with the scans of the same target before it. Pure.
 *
 * Each finding is followed back to the last scan that saw it. A scan "looked for" a finding when every
 * step that reported it then ran to its end, signed in as the same people. A scan that did not look
 * says nothing about a finding, so a shorter scan never makes a list look better, and never hides
 * what a longer scan after it finds gone.
 *
 *   new             no scan saw it before this one
 *   still there     an earlier scan saw it, and no scan since looked for it without seeing it
 *   came back       an earlier scan saw it, a scan since looked and did not see it, and this one saw it
 *   not seen again  an earlier scan saw it, and this scan is the first that looked and did not see it
 *   not looked for  an earlier scan saw it, and no scan since has looked for it, this one included
 *
 * A finding that an earlier scan already found gone, and that is still gone, is in no list.
 *
 * Nothing here changes a finding. Whether one that was not seen again is fixed is for a person to say.
 */

/** One tool saying one thing in one scan, as far as the comparison reads it. */
export interface Sighting {
  findingId: string;
  /** The tool of the step that stored it. Null: the step is not known any more. */
  step: string | null;
  /** Who was signed in. Null: nobody. */
  identity: string | null;
}

export interface ScanSeen {
  id: string;
  sightings: Sighting[];
  /** The tools of the steps that ran to their end. */
  done: string[];
  /** The labels of the identities the scan signed in as. */
  identities: string[];
}

export interface NotLooked {
  findingId: string;
  /** Why this scan says nothing about it, as a sentence. */
  why: string;
}

export interface Compared {
  fresh: string[];
  still: string[];
  back: string[];
  gone: string[];
  notLooked: NotLooked[];
}

/** The step that tests again what the scanners of the same scan reported. It reports nothing by itself, so it is no reason to call a finding looked for. */
export const SECOND_LOOK = "verify";

const each = (ids: Iterable<string>): string[] => [...new Set(ids)].sort();
const list = (words: string[]): string => (words.length <= 1 ? (words[0] ?? "") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`);

/**
 * Why `scan` says nothing about a finding that these sightings of the scan before reported. Null when
 * it looked: every step that reported it ran to its end, with everybody signed in who saw it then.
 */
export function whyNotLooked(reported: Sighting[], scan: Pick<ScanSeen, "done" | "identities">): string | null {
  const own = reported.filter((one) => one.step !== SECOND_LOOK);
  // Only the second look saw it, or nothing is known of who did: nothing says that this scan looked.
  if (own.length === 0 || own.some((one) => one.step === null)) return "Which step reported it before is not known any more, so nothing says that this scan looked for it.";
  const steps = each(own.map((one) => one.step as string)).filter((step) => !scan.done.includes(step));
  const people = each(own.flatMap((one) => (one.identity === null ? [] : [one.identity]))).filter((label) => !scan.identities.includes(label));
  if (steps.length === 0 && people.length === 0) return null;
  const parts = [
    ...(steps.length > 0 ? [`its step${steps.length === 1 ? "" : "s"} ${list(steps)} did not run, or not to ${steps.length === 1 ? "its" : "their"} end`] : []),
    ...(people.length > 0 ? [`it did not sign in as ${list(people)}`] : []),
  ];
  return `This scan did not look for it: ${parts.join(", and ")}.`;
}

/**
 * Compare a scan with the finished scans of the same target before it, the newest first. `firstSeenIn`
 * says, for each finding, the scan that saw it first.
 */
export function compareScans(now: ScanSeen, earlier: ScanSeen[], firstSeenIn: ReadonlyMap<string, string>): Compared {
  const seenNow = new Set(now.sightings.map((one) => one.findingId));
  const result: Compared = { fresh: [], still: [], back: [], gone: [], notLooked: [] };
  for (const id of each([...seenNow, ...earlier.flatMap((scan) => scan.sightings.map((one) => one.findingId))])) {
    if (firstSeenIn.get(id) === now.id) {
      result.fresh.push(id);
      continue;
    }
    // The last scan before this one that saw it, and what it reported. The scans since did not see it.
    const last = earlier.findIndex((scan) => scan.sightings.some((one) => one.findingId === id));
    const reported = last < 0 ? [] : (earlier[last] as ScanSeen).sightings.filter((one) => one.findingId === id);
    const foundGone = last >= 0 && earlier.slice(0, last).some((scan) => whyNotLooked(reported, scan) === null);
    if (seenNow.has(id)) {
      (foundGone ? result.back : result.still).push(id);
    } else if (!foundGone) {
      const why = whyNotLooked(reported, now);
      if (why === null) result.gone.push(id);
      else result.notLooked.push({ findingId: id, why });
    }
  }
  return result;
}

/** The comparison in one sentence, for a scan's page and the Dashboard. */
export function sayCompared(compared: { fresh: number; still: number; back: number; gone: number; notLooked: number }): string {
  const n = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;
  return [
    n(compared.fresh, "new finding", "new findings"),
    ...(compared.back > 0 ? [`${compared.back} that came back`] : []),
    `${compared.still} still there`,
    `${compared.gone} not seen again`,
    ...(compared.notLooked > 0 ? [`${compared.notLooked} that this scan did not look for`] : []),
  ].join(", ");
}

/**
 * What the last finished scan of a target asks a person to look at, as sentences for the Dashboard:
 * findings at High or above that no scan had seen before, and ones that came back. Nothing else of a
 * comparison asks for attention by itself.
 */
export function sayNeedsALook(target: string, high: { fresh: number; back: number }): string[] {
  const findings = (count: number) => `${count} finding${count === 1 ? "" : "s"}`;
  return [
    ...(high.fresh > 0 ? [`The last scan of ${target} found ${high.fresh} new finding${high.fresh === 1 ? "" : "s"} at High or above.`] : []),
    ...(high.back > 0 ? [`In the last scan of ${target}, ${findings(high.back)} at High or above came back.`] : []),
  ];
}
