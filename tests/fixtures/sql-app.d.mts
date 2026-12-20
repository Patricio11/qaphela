import type http from "node:http";

export function createSqlApp(options?: { fixed?: boolean }): {
  server: http.Server;
  /** Every request the site got: `GET /path?query`. */
  opened: string[];
};
