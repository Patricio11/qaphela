import type http from "node:http";

interface RecordPerson {
  password: string;
  order: number;
  card: number;
}
export const RECORD_USERS: { alice: RecordPerson; bob: RecordPerson };
export const RECORD_STRANGER: { name: string; order: number; card: number };
export interface RecordPlanted {
  logins: number;
  /** Reads of a record that belongs to the real customer, which must stay zero. */
  strangerReads: number;
  /** Anything but a read, sign-ins not counted. */
  writes: number;
  requests: number;
  tokens: Map<string, string>;
}
export function createRecordApp(port: number, options?: { fixed?: boolean }): http.Server & { planted: RecordPlanted };
