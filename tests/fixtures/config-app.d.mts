import type http from "node:http";

export const ENV_NAMES: string[];
export function createConfigApp(mode: "careless" | "fixed" | "catchAll", options?: { log?: boolean }): {
  server: http.Server;
  answer(path: string): { status: number; headers: Record<string, string>; body: string };
  /** Every request the site got: `GET /path`. */
  opened: string[];
  /** The made-up values of the file of settings. No test may find them stored. */
  values: { key: string; db: string; payment: string; log?: string };
};
