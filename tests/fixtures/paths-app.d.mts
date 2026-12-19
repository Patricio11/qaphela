import type http from "node:http";

interface Person {
  password: string;
  note: string;
  locker: string;
  key: string;
  shelf: number;
}
interface Tester extends Person {
  card: string;
}
export const PATHS_USERS: { alice: Tester; bob: Tester };
export const PATHS_STRANGER: Omit<Person, "password"> & { name: string };
export interface PathsPlanted {
  /** Requests that asked for the locker or the key of somebody who is not a test account. */
  strangerReads: number;
  /** Anything but a read, sign-ins not counted. */
  writes: number;
  tokens: Map<string, string>;
}
export function createPathsApp(port: number, options?: { checked?: boolean; quiet?: boolean; open?: boolean }): http.Server & { planted: PathsPlanted; options: { checked: boolean } };
