import type http from "node:http";

export const ACTIVE_USER: { name: string; password: string };
export interface ActivePlanted {
  /** Every POST by its address, sign-ins apart. */
  posts: Record<string, number>;
  /** The same, for those that came with a session. */
  signedInPosts: Record<string, number>;
  logins: number;
  requests: number;
}
export function createActiveApp(port: number): http.Server & { planted: ActivePlanted };
