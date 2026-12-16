import type http from "node:http";

interface Person {
  password: string;
  role: string;
  note: string;
  order: number;
  invoice: string;
  doc: string;
  account: string;
  report: number;
}
export const ACCESS_USERS: { alice: Person; bob: Person; carol: Person };
export const STRANGER: Omit<Person, "password" | "role"> & { name: string };
export const ACCESS_SOURCE: Record<string, string>;
export interface AccessPlanted {
  /** Links of the front page that change something and were opened. */
  opened: string[];
  logins: number;
  /** Requests that asked for the record of somebody who is not a test account. */
  strangerReads: number;
  jobRuns: number;
  /** Anything but a read, sign-ins not counted. */
  writes: number;
  requests: number;
  tokens: Map<string, string>;
}
export function createAccessApp(port: number, options?: { fixed?: boolean }): http.Server & { planted: AccessPlanted };
