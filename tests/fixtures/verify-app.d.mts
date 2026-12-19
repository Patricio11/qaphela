import type http from "node:http";

export function createVerifyApp(): {
  server: http.Server;
  /** Every request the site got: `GET /path?query`. */
  opened: string[];
};
