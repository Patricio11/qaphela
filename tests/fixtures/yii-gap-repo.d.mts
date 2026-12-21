export const YII_GAP_SOURCE: Record<string, string>;
export const PLANTED_YII_GAPS: { route: string; file: string; line: number; why: "changes" | "record" | "beside"; confidence: "low" | "medium" }[];
export function writeYiiGapRepo(root: string): string;
