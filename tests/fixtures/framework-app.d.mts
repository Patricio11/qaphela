import type http from "node:http";
export const LOG_SECRET: string;
export const FRAMEWORK_ANSWERS: Record<"laravel" | "nextjs", string[]>;
export function createFrameworkApp(options: { kind: "laravel" | "nextjs"; mode?: "open" | "closed" | "every" }): { server: http.Server; opened: string[]; set: (mode: "open" | "closed" | "every") => void };
