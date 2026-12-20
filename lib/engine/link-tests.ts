import { baseOf, inlineSpecification, isSpecification } from "./api-docs";
import { addressAt, SOURCE } from "./path-facts";
import type { Fact, Facts, FindingLocation } from "./types";

/**
 * The tests of a link of an attack path (ROADMAP.md, Phase 5: "a missing link can be sent back to
 * verification as a test"). Pure: no network and no files. The verification stage asks and reads,
 * and what it got is judged here.
 *
 * A link says that what one finding gives is what the next one needs. Two findings can both be so
 * while the join between them is only likely. Where a test that only reads can show the join, the
 * stage runs it and stores what it saw as an observation of its own. Three tests exist:
 *
 *   a script and a cookie       the page is loaded once more and the script says which cookies it
 *                               reads (`path-facts.ts`, `cookieProbeUrl`).
 *   a `.git` folder and a key   the commit that the folder hands out is looked for in the source
 *                               that was scanned, and one object of the folder is fetched.
 *   a specification and an      the file is read for the addresses it names, and those where the
 *   address                     scan found something without a page leading there are kept.
 *
 * No test exists for a link through a session or through being signed in: it would mean using a
 * session somewhere it was not made for, which no scan does by itself. `whatWouldProve` says so.
 */

const HASH = /^[0-9a-f]{40}$/;

/** The `.git` folder an address is in, with its last slash: `http://shop.test/app/.git/`. Null: it is in none. */
export function gitFolderOf(url: string): string | null {
  try {
    const parsed = new URL(url);
    const at = /^(.*?\/\.git)(?:\/|$)/.exec(parsed.pathname);
    return at ? `${parsed.origin}${at[1]}/` : null;
  } catch {
    return null;
  }
}

/** What `HEAD` of a repository says: the name of a branch, or a commit. Null: it is no such file. */
export function headOf(body: string): { ref: string } | { hash: string } | null {
  const text = body.trim();
  const ref = /^ref: (refs\/[A-Za-z0-9._\/-]{1,200})$/.exec(text)?.[1];
  if (ref && !ref.includes("..")) return { ref };
  return HASH.test(text) ? { hash: text } : null;
}

/** The commit in the file of a branch. Null: the answer is no such file. */
export const hashIn = (body: string): string | null => (HASH.test(body.trim()) ? body.trim() : null);

/** The commit of a branch in `packed-refs`. Null: the branch is not in it. */
export function packedHash(body: string, ref: string): string | null {
  for (const line of body.split("\n")) {
    const [hash, name] = line.trim().split(" ");
    if (name === ref && hash && HASH.test(hash)) return hash;
  }
  return null;
}

/** Where a repository keeps an object that is not packed. */
export const objectPath = (hash: string) => `objects/${hash.slice(0, 2)}/${hash.slice(2)}`;

/**
 * True when an answer has the form of an object of a repository. Such a file is compressed. The
 * proxy keeps the text of an answer only when the answer says it is text, so a compressed file
 * arrives either with no text at all, or, from a server that calls everything text, as text that
 * starts with the letter x, as every such file does. A page of words is neither.
 *
 * That is a weak sign by itself, so it counts only beside a control: the same request for an object
 * that cannot exist has to be refused (`judgeSource`).
 */
export function looksLikeObject(answer: { status: number; body: string; contentType: string }): boolean {
  if (answer.status < 200 || answer.status >= 300 || /html|json|xml/i.test(answer.contentType)) return false;
  return answer.body === "" ? answer.contentType !== "" && !/^text\//i.test(answer.contentType) : answer.body.startsWith("x") && !/^x?\s*</.test(answer.body);
}

/** The path of an object that no repository holds: for the control. `random`: 40 characters of 0 to 9 and a to f. */
export const madeUpObject = (random: string) => objectPath(random);

export interface SourceSeen {
  /** The `.git` folder that was asked. */
  folder: string;
  /** The commit the folder hands out. Null: it could not be read, and `why` says what came. */
  hash: string | null;
  why?: string;
  /** Whether that commit is in the source that was scanned. Null: the source has no repository to compare with. */
  inSource: boolean | null;
  /** Whether the object of that commit came back. Null: it was not asked for. */
  object: boolean | null;
  /** Whether an object that cannot exist was refused. Without that, an object that came back says nothing. */
  control?: boolean;
}

export interface LinkSeen {
  /** True when the join was seen. Only then is anything declared. */
  shown: boolean;
  reason: string;
  evidence: string[];
  facts?: Facts;
}

/**
 * Is the repository that the site hands out the source that was scanned? Shown when the commit it is
 * at is a commit of that source, and one object of the repository was fetched: then what is in the
 * source can be taken from the site. Only the first seven characters of the commit are kept, as a
 * person writes one. Nothing of the object is kept.
 */
export function judgeSource(seen: SourceSeen): LinkSeen {
  const asked = [`GET ${seen.folder}HEAD and the file of its branch`, "Signed in: no"];
  if (seen.hash === null) return { shown: false, reason: `The link to the source was tested and could not be told: ${seen.why ?? "the folder did not say which commit it is at"}.`, evidence: asked };
  const short = seen.hash.slice(0, 7);
  const at = [...asked, `The repository that is handed out is at commit ${short}.`];
  if (seen.inSource === null) return { shown: false, reason: "The link to the source was tested and could not be told: the source that was scanned has no repository of its own to compare with.", evidence: at };
  if (!seen.inSource) {
    return {
      shown: false,
      reason: `The link to the source was tested and not shown: commit ${short} is not in the source that was scanned. It may be another repository, or a commit that the scanned copy does not hold.`,
      evidence: [...at, "That commit was not found in the source that was scanned."],
    };
  }
  const same = [...at, "That commit is in the source that was scanned."];
  if (!seen.object) {
    return {
      shown: false,
      reason: `The link to the source was tested and not shown: commit ${short} is in the source that was scanned, but its object did not come back. The objects may be packed, which this step does not read.`,
      evidence: [...same, `GET ${seen.folder}${objectPath(seen.hash).slice(0, 18)}... did not give an object.`],
    };
  }
  if (!seen.control) {
    return {
      shown: false,
      reason: `The link to the source was tested and could not be told: commit ${short} is in the source that was scanned, but the site answers in the same way for an object that cannot exist.`,
      evidence: [...same, "A request for an object that cannot exist was not refused, so an answer for the real one says nothing."],
    };
  }
  return {
    shown: true,
    reason: `The link to the source was tested and shown: the repository that the site hands out is at commit ${short}, which is a commit of the source that was scanned, and the object of that commit was fetched.`,
    evidence: [...same, "The object of that commit came back as a file and not as a page of words. Content: not kept", "A request for an object that cannot exist was refused."],
    facts: { gives: [SOURCE], shown: [SOURCE] },
  };
}

/** No more addresses are declared for one specification than this. */
export const MOST_ADDRESSES = 20;

/**
 * The addresses a specification names, as patterns of paths on an origin: `/api/users/{id}`. Null:
 * the text is not one that this step reads (YAML is not read).
 */
export function addressesNamed(body: string, origin: string): string[] | null {
  const spec = inlineSpecification(body);
  if (spec === null || !isSpecification(spec)) return null;
  const base = new URL(`${baseOf(spec, origin)}/`).pathname.replace(/\/+$/, "");
  return Object.keys(spec.paths as Record<string, unknown>)
    .filter((path) => path.startsWith("/"))
    .map((path) => `${base}${path}`)
    .sort();
}

/** True when a path is one that a pattern names: the same parts, where `{id}` stands for any one part. */
export function names(pattern: string, pathname: string): boolean {
  const [want, got] = [pattern.replace(/\/+$/, "").split("/"), pathname.replace(/\/+$/, "").split("/")];
  return want.length === got.length && want.every((part, index) => (/^\{[^}]+\}$/.test(part) ? (got[index] ?? "") !== "" : part === got[index]));
}

/**
 * What a specification that is handed out gives, for attack paths: the addresses it names where this
 * scan found something, and which the crawl of a visitor did not reach by the pages of the site.
 * `found`: where the findings of this scan are. `crawled`: what the crawl reached as a visitor.
 */
export function addressesGiven(patterns: readonly string[], origin: string, found: readonly FindingLocation[], crawled: readonly string[]): Fact[] {
  const reached = new Set(
    crawled.flatMap((one) => {
      try {
        const url = new URL(one);
        return url.origin === origin ? [url.pathname.replace(/\/+$/, "")] : [];
      } catch {
        return [];
      }
    }),
  );
  const given = new Map<string, Fact>();
  for (const location of found) {
    const at = addressAt(location);
    if (at === null || !at.value.startsWith(`${origin}/`)) continue;
    const pathname = at.of ?? "";
    if (reached.has(pathname.replace(/\/+$/, "")) || !patterns.some((pattern) => names(pattern, pathname))) continue;
    given.set(at.value, at);
  }
  return [...given.values()].sort((a, b) => a.value.localeCompare(b.value)).slice(0, MOST_ADDRESSES);
}

/** The line of evidence for what a specification names. */
export function addressLine(patterns: readonly string[] | null, given: readonly Fact[]): string {
  if (patterns === null) return "Read for the addresses it names, for attack paths: the file is not JSON, which is all this step reads.";
  if (given.length === 0) return `Read for the addresses it names, for attack paths: ${patterns.length}. None of them is an address where this scan found something and that no page of the site leads to.`;
  return `Read for the addresses it names, for attack paths: ${patterns.length}. This scan found something at ${given.map((one) => one.of ?? one.value).join(", ")}, and no page of the site leads there.`;
}

/**
 * What would prove a link that is not proven, in a sentence for the page of paths. Null: the link is
 * proven, or nothing more can be said than its own sentence says.
 */
export function whatWouldProve(kind: Fact["kind"], state: "proven" | "supported" | "unproven"): string | null {
  if (state === "proven") return null;
  switch (kind) {
    case "session":
    case "role":
      return "No test of this link exists: it would mean using a session where it was not made, which a scan does not do by itself.";
    case "script":
      return "Tested on a Deep scan: the page is loaded in a browser once more, and the script says which cookies it can read.";
    case "source":
      return "Tested in every scan that sees both: the commit that the folder hands out is looked for in the source that was scanned.";
    case "address":
      return "Tested in every scan that sees both: the specification is read for the address.";
    case "identifier":
      return "Tested by the access check of a scan that signs in as the reader who was handed the identifier.";
  }
}
