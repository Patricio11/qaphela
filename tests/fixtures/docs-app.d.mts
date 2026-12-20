import type http from "node:http";

export const DOCS_SPEC: { script: Record<string, unknown>; link: Record<string, unknown> };
export const DOCS_BASE: Record<"script" | "link" | "none", string>;
export function createDocsApp(shape: "script" | "link" | "none"): {
  server: http.Server;
  /** Every request the site got: `GET /path?query`. */
  opened: string[];
};
