export const VULNERABLE_SAST: { rule: string; file: string; line: number }[];
export const VULNERABLE_ADVISORIES: Record<string, string[]>;
export const VULNERABLE_CHECKS: string[];
export const VULNERABLE_ROUTES: string[];
export const VULNERABLE_PAIR: { route: string; file: string; cwe: string };
export const VULNERABLE_KEY_FILE: { file: string; line: number };
export function writeVulnerableRepo(root: string): { root: string; key: string; firstCommit: string };
