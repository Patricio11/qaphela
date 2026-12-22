import type { Server } from "node:http";

export const HEADER_USERS: { carol: string; dave: string };
export function createHeaderApp(
  port: number,
  options?: { fixed?: boolean; cacheIgnoresQuery?: boolean; search?: boolean; pentest?: boolean; language?: boolean },
): Server & { planted: { logins: number; logouts: number; poisoned: number; languages: number; writes: string[]; secrets: string[]; docsToken: string } };
