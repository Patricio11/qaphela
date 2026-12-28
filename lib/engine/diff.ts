import type { FindingLocation } from "./types";

/**
 * One scan compared with the scans of the same target before it. Pure.
 *
 * Each finding is followed back to the last scan that saw it. A scan "looked for" a finding when every
 * step that reported it then ran to its end, signed in as the same people, and asked at the same
 * place where that is known of both scans. A scan that did not look says nothing about a finding, so
 * a shorter scan never makes a list look better, and never hides what a longer scan after it finds
 * gone.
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

/**
 * The steps of the crawl. Every later step is given the places they reached, with the answers. So a
 * step that asked for nothing at a place the crawl reached chose not to: it had seen the answer.
 */
export const CRAWL = ["httpx", "katana"];

/**
 * The steps that are handed what the crawl reached and work from it (`state.siteMap` and
 * `state.reached` in `lib/scan/tools/`). Only for these does a place the crawl reached count as
 * looked at. A step that is not named here goes by a list of its own, as nuclei does by its
 * templates: it looked at a place only when it asked there itself. A new step is not named here
 * until a person adds it, and until then the stricter rule holds for it.
 */
export const HANDED_THE_CRAWL = ["access", "config", "exposure", "gitleaks-scripts", "headers", "oob", "payment-pages", "schemathesis", "zap"];

/** One tool saying one thing in one scan, as far as the comparison reads it. */
export interface Sighting {
  findingId: string;
  /** The tool of the step that stored it. Null: the step is not known any more. */
  step: string | null;
  /** Who was signed in. Null: nobody. */
  identity: string | null;
}

/** One step of a scan: its tool, who it ran as, and whether it ran to its end. */
export interface StepRan {
  tool: string;
  /** The label of the identity it ran as. Null: as a visitor, for everybody at once, or it is not known. */
  identity: string | null;
  done: boolean;
}

export interface ScanSeen {
  id: string;
  sightings: Sighting[];
  /** The tools of the steps that ran to their end. */
  done: string[];
  /**
   * Every step of the scan, with who it ran as. Where it is here, a finding is judged by the step of
   * the reader who saw it (`stepMissing`), and not by the name of the tool alone.
   */
  ran?: StepRan[];
  /** The labels of the identities the scan signed in as. */
  identities: string[];
  /**
   * For each step whose places were kept: where it asked and was let through (`placeOf`). A step that
   * is not here: what it asked for is not known, and nothing is concluded from the place.
   */
  asked?: ReadonlyMap<string, ReadonlySet<string>>;
}

/**
 * The place of an address, as the comparison reads it: host, port and path, without the query. Null:
 * not an address of the web.
 */
export function placeOf(url: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  return `${parsed.hostname}:${parsed.port || (parsed.protocol === "https:" ? "443" : "80")}${parsed.pathname}`;
}

/** The place of a container image, by its name without tag or digest. No address of the web reads like it. */
export const imagePlace = (repository: string): string => `image ${repository}`;

/** The place of a finding, for the question whether a scan looked there. Null: it has none that is kept. */
export function placeOfFinding(location: FindingLocation): string | null {
  if (location.kind === "url") return placeOf(location.value);
  return location.kind === "package" && location.image ? imagePlace(location.image) : null;
}

/**
 * The place a request went to, from what the egress proxy wrote of it. Null: the proxy refused it,
 * or no path is known of it.
 */
export function placeAsked(request: { host: string; port: number; path?: string; decision: "allow" | "deny" }): string | null {
  if (request.decision !== "allow" || request.path === undefined) return null;
  // A proxy is also asked with the whole address in the place of the path.
  if (/^https?:\/\//i.test(request.path)) return placeOf(request.path);
  if (!request.path.startsWith("/")) return null;
  let pathname: string;
  try {
    // Read as `placeOf` reads the address of a finding, so that both write one path the same way.
    pathname = new URL(`http://host${request.path}`).pathname;
  } catch {
    return null;
  }
  return `${request.host.toLowerCase()}:${request.port}${pathname}`;
}

/** No more places than this are kept for one step. A step that asked at more keeps none, and nothing is concluded from it. */
export const MOST_PLACES = 20_000;

/** The places a step asked at, once each, from the proxy's lines of its turn. Null: more than are kept. */
export function placesAsked(requests: Parameters<typeof placeAsked>[0][]): string[] | null {
  const places = new Set<string>();
  for (const request of requests) {
    const place = placeAsked(request);
    if (place !== null) places.add(place);
    if (places.size > MOST_PLACES) return null;
  }
  return [...places].sort();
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

/** True when the scan tried to sign in as `label` and that step did not run to its end. */
const signInFailed = (ran: StepRan[] | undefined, label: string): boolean => ran?.some((one) => one.tool === "sign-in" && one.identity === label && !one.done) ?? false;

/**
 * The step that would see this sighting again, when it did not run to its end in a scan with these
 * steps. Null: it ran.
 *
 * A tool that has a step for the very reader is judged by that step: ZAP as a visitor that finished
 * says nothing of what ZAP signed in as alice would have seen, and the other way round. A tool with
 * one step for everybody (the access step, the headers step) is judged by that one. The steps of a
 * scan stored before the reader of a step was kept all have none, and are judged by the tool alone.
 */
function stepMissing(ran: StepRan[], sighting: { step: string; identity: string | null }): string | null {
  const ofTool = ran.filter((one) => one.tool === sighting.step);
  const own = ofTool.filter((one) => one.identity === sighting.identity);
  if (own.length > 0) return own.some((one) => one.done) ? null : sighting.identity === null ? sighting.step : `${sighting.step} as ${sighting.identity}`;
  // No step for this very reader: the step for everybody, or, for a sighting as a visitor, any step of the tool.
  return ofTool.some((one) => one.done && (one.identity === null || sighting.identity === null)) ? null : sighting.step;
}

/**
 * Whether a scan with these steps looked, with `tool`, for what was seen as `identity`: the step for
 * that reader ran to its end, and the sign-in of the reader worked. For the attack paths
 * (`lib/scan/paths.ts`), which ask it of each later run of a target.
 */
export function ranAs(ran: StepRan[], tool: string, identity: string | null): boolean {
  return stepMissing(ran, { step: tool, identity }) === null && (identity === null || !signInFailed(ran, identity));
}

/**
 * Why `scan` says nothing about a finding that these sightings of the scan before reported. Null when
 * it looked: every step that reported it ran to its end, with everybody signed in who saw it then.
 *
 * `where`: the place of the finding, and what the steps of the scan that saw it asked for. A step that
 * asked at the place then did not look now when it asked for nothing there and the crawl did not reach
 * the place either. A place the crawl reached was looked at: the step was handed its answer. Where it
 * is not known of both scans what the step asked for, or of this scan what its crawl asked for, or the
 * step did not ask at that place then either (the place of a finding is not always an address that was
 * asked for), nothing is concluded from the place.
 */
export function whyNotLooked(reported: Sighting[], scan: Pick<ScanSeen, "done" | "identities" | "asked" | "ran">, where?: { place: string; then: ScanSeen["asked"] }): string | null {
  const own = reported.filter((one) => one.step !== SECOND_LOOK);
  // Only the second look saw it, or nothing is known of who did: nothing says that this scan looked.
  if (own.length === 0 || own.some((one) => one.step === null)) return "Which step reported it before is not known any more, so nothing says that this scan looked for it.";
  // Not signed in as somebody who saw it: the scan has no such identity, or its sign-in did not work.
  const people = each(own.flatMap((one) => (one.identity === null ? [] : [one.identity]))).filter((label) => !scan.identities.includes(label) || signInFailed(scan.ran, label));
  const { ran } = scan;
  const steps = ran
    ? // Nothing more is said of the step of a reader the scan was not signed in as: that is said by itself.
      each(own.flatMap((one) => (one.identity !== null && people.includes(one.identity) && ran.some((step) => step.tool === one.step && step.identity === one.identity) ? [] : [stepMissing(ran, { step: one.step as string, identity: one.identity })])).flatMap((step) => (step === null ? [] : [step])))
    : each(own.map((one) => one.step as string)).filter((step) => !scan.done.includes(step));
  // The crawl of this scan: known when the places of each of its steps that ran were kept.
  const crawlKnown = CRAWL.every((step) => !scan.done.includes(step) || scan.asked?.has(step));
  const crawlReached = where !== undefined && CRAWL.some((step) => scan.asked?.get(step)?.has(where.place));
  const notAsked = each(own.map((one) => one.step as string)).filter((step) => {
    if (!where || !scan.done.includes(step)) return false;
    const [then, now] = [where.then?.get(step), scan.asked?.get(step)];
    // An image is read or it is not, and a scan that reported it had read it.
    if (where.place.startsWith(imagePlace(""))) return now !== undefined && !now.has(where.place);
    return then !== undefined && now !== undefined && then.has(where.place) && !now.has(where.place);
  });
  // A step that works from the crawl: the crawl must not have reached the place either, and that must be known.
  const away = notAsked.filter((step) => HANDED_THE_CRAWL.includes(step) && crawlKnown && !crawlReached);
  // A step with a list of its own: that it did not ask there is all there is to know.
  const alone = notAsked.filter((step) => !HANDED_THE_CRAWL.includes(step));
  if (steps.length === 0 && people.length === 0 && away.length === 0 && alone.length === 0) return null;
  const parts = [
    ...(steps.length > 0 ? [`its step${steps.length === 1 ? "" : "s"} ${list(steps)} did not run, or not to ${steps.length === 1 ? "its" : "their"} end`] : []),
    ...(away.length > 0 && where ? [`its step${away.length === 1 ? "" : "s"} ${list(away)} asked for nothing at ${where.place}, which the crawl did not reach either`] : []),
    ...(alone.length > 0 && where ? [where.place.startsWith(imagePlace("")) ? `it did not read the ${where.place}` : `its step${alone.length === 1 ? "" : "s"} ${list(alone)} asked for nothing at ${where.place}`] : []),
    ...(people.length > 0 ? [`it did not sign in as ${list(people)}`] : []),
  ];
  return `This scan did not look for it: ${parts.join(", and ")}.`;
}

/**
 * Compare a scan with the finished scans of the same target before it, the newest first. `firstSeenIn`
 * says, for each finding, the scan that saw it first.
 */
export function compareScans(now: ScanSeen, earlier: ScanSeen[], firstSeenIn: ReadonlyMap<string, string>, places: ReadonlyMap<string, string> = new Map()): Compared {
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
    const place = places.get(id);
    const where = place !== undefined && last >= 0 ? { place, then: (earlier[last] as ScanSeen).asked } : undefined;
    const foundGone = last >= 0 && earlier.slice(0, last).some((scan) => whyNotLooked(reported, scan, where) === null);
    if (seenNow.has(id)) {
      (foundGone ? result.back : result.still).push(id);
    } else if (!foundGone) {
      const why = whyNotLooked(reported, now, where);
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
