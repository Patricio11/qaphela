/**
 * What an application itself says about the role of an account: in the answer about that account, or in
 * its token. Only the few fields that name a role are read. Nothing else of the answer or the token leaves
 * this file, so it can be shown and stored.
 *
 * It is what the application says, and not proof of what the account may do.
 *
 * Pure. Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */

export interface RoleFact {
  field: string;
  value: string;
}

const NAMES = new Set(["role", "roles", "rolename", "userrole", "userroles", "usertype", "accounttype", "accountrole", "authorities", "groups", "cognito:groups"]);
const FLAGS = new Set(["admin", "isadmin", "isadministrator", "superuser", "issuperuser", "issuperadmin", "staff", "isstaff"]);
/** Where an answer puts the account it is about. Other objects may be about other people. */
const WRAPPERS = new Set(["data", "result", "response", "payload", "user", "currentuser", "profile", "account", "me", "session", "principal", "attributes", "claims", "realmaccess", "appmetadata"]);
const WORD = /^\p{L}[\p{L}\p{N} _:./-]{0,39}$/u;
const MAX_FACTS = 5;

/** `user_role`, and `https://shop.test/roles` as some providers write a claim. */
const plain = (name: string) => (name.split("/").at(-1) ?? "").replace(/[_-]/g, "").toLowerCase();

function wordsOf(value: unknown): string[] {
  if (typeof value === "string") return WORD.test(value) ? [value] : [];
  if (Array.isArray(value)) return value.slice(0, MAX_FACTS).flatMap((one) => (Array.isArray(one) ? [] : wordsOf(one)));
  if (value === null || typeof value !== "object") return [];
  const { name, slug, authority } = value as Record<string, unknown>;
  const given = [name, slug, authority].find((one) => typeof one === "string");
  return given === undefined ? [] : wordsOf(given);
}

export function roleFacts(value: unknown, depth = 0): RoleFact[] {
  if (value === null || typeof value !== "object" || Array.isArray(value) || depth > 3) return [];
  const found: RoleFact[] = [];
  for (const [name, inside] of Object.entries(value)) {
    const key = plain(name);
    const field = key.slice(0, 40);
    if (NAMES.has(key)) found.push(...wordsOf(inside).map((word) => ({ field, value: word })));
    else if (FLAGS.has(key) && typeof inside === "boolean") found.push({ field, value: String(inside) });
    else if (WRAPPERS.has(key)) found.push(...roleFacts(inside, depth + 1));
  }
  return found.slice(0, MAX_FACTS);
}

/** The same from every token among these credentials that can be read. An encrypted or opaque one says nothing. */
export function tokenRoles({ cookies, headers }: { cookies: Record<string, string>; headers: Record<string, string> }): RoleFact[] {
  const found: RoleFact[] = [];
  for (const value of [...Object.values(headers), ...Object.values(cookies)]) {
    const part = /(?:^|\s|%20)eyJ[\w-]+\.([\w-]+)\.[\w-]*$/.exec(value)?.[1];
    if (!part) continue;
    try {
      found.push(...roleFacts(JSON.parse(Buffer.from(part, "base64url").toString("utf8"))));
    } catch {
      // Not a token after all.
    }
  }
  return found.slice(0, MAX_FACTS);
}
