import type http from "node:http";

export const SENSITIVE_USERS: Record<"alice" | "bob" | "root", { password: string; role: string; org: number }>;
export const SENSITIVE_STRANGER: { org: number };
export interface SensitivePlanted {
  logins: number;
  /** Reads of the list of an organisation that belongs to no test account. */
  strangerReads: number;
  requests: number;
  /** Every POST by its address, sign-ins apart. */
  posts: Record<string, number>;
  /** The same, for those that came with a session. */
  signedInPosts: Record<string, number>;
  tokens: Map<string, string>;
}
export function createSensitiveApp(port: number, options?: { fixed?: boolean }): http.Server & { planted: SensitivePlanted };
