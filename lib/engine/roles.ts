import type { RoleFact } from "@/scanner-images/egress-proxy/roles";
import type { Reached } from "./access";

/**
 * What kind of account an identity is. A role that a person gave is the baseline. Without one there may be
 * evidence, which is a hint for a person and no proof: it decides how careful Qaphela is, and is never a
 * finding. Pure.
 */

export type Likely = "elevated" | "ordinary";
export type Standing = Likely | "unknown";

interface Account {
  id: string | null;
  role: string;
  likely?: Likely;
}

const ELEVATED = /\b(admin\w*|root|super\w*|owner|manager|staff|support|moderator|operator|auditor)\b/i;
const spaced = (text: string) => text.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/_/g, " ");
/** Does the name of a role say that it may do more than an ordinary account? */
export const isElevated = (role: string) => ELEVATED.test(spaced(role));
const ORDINARY = /^(?:role |default )?(?:users?|members?|customers?|clients?|buyers?|shoppers?|guests?|basic|standard|regular|subscribers?|students?|patients?)$/i;

export function standing({ role, likely }: Account): Standing {
  if (role !== "") return isElevated(role) ? "elevated" : "ordinary";
  return likely ?? "unknown";
}

/** May this reader be meant to open a record of that owner? Only a person can say, so it is not a finding. */
export function mayBeMeant(viewer: Account, owner: Account): boolean {
  if (viewer.id === null) return false;
  const what = standing(viewer);
  return what === "unknown" || (what === "elevated" && standing(owner) !== "elevated");
}

/** Why it waits for a person, as a sentence. */
export function whyMeant(viewer: Account): string {
  if (viewer.role !== "") return "An administrator may be meant to.";
  return viewer.likely === "elevated" ? "No role is set, and it looks like an administrator, who may be meant to." : "No role is set, so it may be meant to.";
}

/** `/admin/users`: an address whose name says whom it is for. */
export const isAdminRoute = (route: string) => /(^|\/)(admin\w*|super-?admin|back-?office|staff)(\/|\?|$)/i.test(route);

/** What a scan keeps about the role of one identity. */
export interface RoleReport {
  id: string;
  label: string;
  /** As a person gave it. Empty: not given. */
  role: string;
  likely: Likely | null;
  evidence: string[];
  /** It signs in with a password alone. Absent: it does not, or that is not known, as with a copied cookie. */
  passwordOnly?: boolean;
}

const MOST_LINKS = 3;

export function roleReport(identity: { id: string; label: string; role: string }, told: { where: string; facts: RoleFact[] }[], reached: Reached[]): RoleReport {
  const facts = told.flatMap((one) => one.facts);
  const links = [...new Set(reached.filter((one) => one.by === identity.id && !one.handed && one.status >= 200 && one.status < 300).map((one) => new URL(one.url).pathname))].filter(
    (path) => isAdminRoute(path) && !reached.some((one) => one.by === null && new URL(one.url).pathname === path),
  );
  const names = facts.filter((fact) => fact.value !== "true" && fact.value !== "false");
  const elevated = links.length > 0 || names.some((fact) => isElevated(fact.value)) || facts.some((fact) => fact.value === "true");
  const ordinary = names.length > 0 && names.every((fact) => ORDINARY.test(spaced(fact.value)));
  return {
    ...identity,
    // When two of them disagree, the more careful one counts.
    likely: elevated ? "elevated" : ordinary ? "ordinary" : null,
    evidence: [...new Set([...told.flatMap(({ where, facts: own }) => own.map((fact) => `${where} says ${fact.field}: ${fact.value}.`)), ...(links.length > 0 ? [`Links lead it to ${links.slice(0, MOST_LINKS).join(", ")}.`] : [])])],
  };
}
