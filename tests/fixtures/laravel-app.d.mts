import type { Server } from "node:http";

export const LARAVEL_SOURCE: Record<string, string>;
export const LARAVEL_CHANGES: string[];
export const LARAVEL_READS: string[];
export function createLaravelApp(): Server & { opened: string[] };
