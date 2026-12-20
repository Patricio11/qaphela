import type http from "node:http";
export const OTHER_HOST: string;
export const NEW_HOST: string;
export const PLANTED_PAYMENT: { rule: string; path: string; severity: string; confidence: string }[];
export function pagesOf(mode?: "first" | "released"): Record<string, [string, string]>;
export function createPaymentApp(options?: { mode?: "first" | "released" }): { server: http.Server; opened: string[]; set: (mode: "first" | "released") => void };
