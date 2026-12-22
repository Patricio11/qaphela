/**
 * The proof that a target belongs to the person who registered it (Rule 1, ROADMAP Phase 11).
 *
 * One of two is enough, and both hold one line with the token of the target: a small text file that the
 * target itself hands out under `/.well-known/`, or a TXT record of its name. Only somebody who can put a
 * file on the server, or who decides what its name says, can do either. Pure: nothing here asks anybody.
 */

export type OwnershipMethod = "file" | "dns";

/** What the last look found. Kept with the target, and shown as it is. */
export interface Ownership {
  ok: boolean;
  method?: OwnershipMethod;
  /** ISO time of the look. */
  checkedAt: string;
  /** One sentence for a person. Never the token of another target, never a page of the target. */
  note: string;
}

export const PROOF_PATH = "/.well-known/qaphela-verification.txt";
const PREFIX = "qaphela-verification=";
/** The most of a file that is read. A proof is one line. */
export const MOST_READ = 4096;

/** The line that both ways hold. */
export const proofLine = (token: string) => `${PREFIX}${token}`;

/** Where the file is asked for: on the origin of the target, whatever folder its scope names. */
export const proofUrl = (baseUrl: string) => new URL(PROOF_PATH, new URL(baseUrl).origin).href;

/** The names whose TXT records are asked: one of its own for the proof, then the name itself. Null: an address has no records. */
export function proofNames(baseUrl: string): string[] | null {
  const host = new URL(baseUrl).hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (/^[\d.]+$/.test(host) || host.includes(":") || !host.includes(".")) return null;
  return [`_qaphela.${host}`, host];
}

/** Is the line in this text, alone on a line of its own? A page that only quotes it somewhere does not count. */
export function holdsProof(text: string, token: string): boolean {
  if (token.length < 16) return false;
  return text
    .slice(0, MOST_READ)
    .replace(/^\uFEFF/, "")
    .split(/\r?\n/)
    .some((line) => line.trim() === proofLine(token));
}

/** What the file's answer says. `location`: where a redirect leads, which is never followed. */
export function judgeFile(answer: { status: number; body: string; location?: string | null }, token: string): { ok: boolean; note: string } {
  if (answer.status >= 300 && answer.status < 400) return { ok: false, note: `${PROOF_PATH} sends the request on to another address. The file has to answer itself, with 200.` };
  if (answer.status !== 200) return { ok: false, note: `${PROOF_PATH} answered ${answer.status}. Put the file there, so that it answers 200.` };
  if (!holdsProof(answer.body, token)) return { ok: false, note: `${PROOF_PATH} answered 200, but the line of this target is not in it, alone on a line.` };
  return { ok: true, note: `${PROOF_PATH} holds the line of this target.` };
}

/** What the TXT records say. Each record is its pieces put together, as DNS hands them out. */
export function judgeTxt(records: string[], token: string): boolean {
  return token.length >= 16 && records.some((one) => one.trim() === proofLine(token));
}

/**
 * Is a proof asked of this target at all? Never of this computer itself: only somebody at this computer can
 * run something there. `local`: the names that the hosts file of this computer gives to this computer.
 * `contained`: the target is a Docker container on a network of its own.
 */
export function needsProof(target: { baseUrl: string }, about: { required: boolean; local: string[]; contained: boolean }): boolean {
  if (!about.required || about.contained) return false;
  const host = new URL(target.baseUrl).hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return !(host === "localhost" || host === "::1" || /^127(?:\.\d{1,3}){3}$/.test(host) || about.local.includes(host));
}

/** What a scan that may not start is told. */
export const NOT_PROVEN = (host: string, note: string) =>
  `Blocked: it is not proven that ${host} is yours. ${note} The page of the target says what to put where. This platform asks for the proof before every scan.`;
