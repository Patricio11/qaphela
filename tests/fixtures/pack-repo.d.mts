export const PLANTED_PACKS: Record<"nextjs" | "laravel", { rule: string; file: string; line: number }[]>;
export function writePackRepo(root: string, pack: "nextjs" | "laravel"): string;
export const PLANTED_GENERAL: Record<"nextjs" | "laravel", { rule: string; file: string; line: number }[]>;
export const PLANTED_LARAVEL_GAPS: { route: string; file: string; line: number; why: "changes" | "beside"; confidence: "low" | "medium" }[];
export const PLANTED_GAPS: { route: string; file: string; line: number; why: "changes" | "beside"; confidence: "low" | "medium" }[];
