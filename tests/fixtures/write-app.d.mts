import type http from "node:http";

interface Person {
  password: string;
  role: string;
  note: string;
}
export const WRITE_USERS: { alice: Person; bob: Person; carol: Person };
export const THROWAWAY: string;
export const SECOND_THROWAWAY: string;
export const STRANGER_TEXT: string;
export const RECOVERY_WEAK: string[];
export interface FixtureMail {
  to: string;
  text: string;
  html: string;
}
export interface WritePlanted {
  strangerChanges: number;
  strangerReads: number;
  /** "update notes", in order. */
  changes: string[];
  secrets: Set<string>;
  resetsAskedFor: string[];
}
export function createWriteApp(port: number, options?: { fixed?: boolean; weak?: string[]; delay?: number; codes?: boolean; /** The status of a refused reset. */ refusal?: number; /** Only the first reset works, and then everything is an error. */ dead?: boolean; lifetimeMs?: number; now?: () => number; deliver?: (mail: FixtureMail) => Promise<void> | void }): http.Server & { planted: WritePlanted; records: Map<string, { owner: string; title: string; made: boolean }> };
export function sendMail(port: number, mail: FixtureMail): Promise<void>;
