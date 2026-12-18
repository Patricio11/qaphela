export const PLANTED_NPM: Record<string, string>;
export const PLANTED_COMPOSER: Record<string, string>;
export const PLANTED_EXPLOITED: Record<string, string>;
export const PLANTED_IMPORTS: { imported: Record<string, string[]>; notImported: string[]; cannotTell: string[] };
export const NOT_THE_PROJECTS: string[];
export const PLANTED_ADVISORIES: Record<string, string[]>;
export const PLANTED_CHECKS: string[];
export const PLANTED_FILES: Record<string, string>;
export function writePlantedRepo(root: string): string;
