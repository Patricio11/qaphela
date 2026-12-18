import type http from "node:http";

export function createExposureApp(mode: "open" | "fixed"): {
  server: http.Server;
  answer(path: string): { status: number; headers: Record<string, string>; body: string };
  /** Every request the site got: `GET /path`. */
  opened: string[];
  /** The made-up values that no row of a scan may hold. */
  values: string[];
  customers: { id: number; name: string; email: string; phone: string; id_number: string; date_of_birth: string; account_number: string; iban: string }[];
  orders: { name: string; email: string; card: string; phone: string }[];
  staff: { team: string; email: string }[];
  contact: string;
  hash: string;
  key: string;
};
