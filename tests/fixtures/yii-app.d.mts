import type { Server } from "node:http";

export const YII_SOURCE: Record<string, string>;
export const YII_CHANGES: string[];
export const YII_READS: string[];
export function createYiiApp(): Server & { opened: string[] };
