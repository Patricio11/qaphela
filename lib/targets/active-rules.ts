import type { ActiveRules } from "@/scanner-images/egress-proxy/guard";
import { guardReason } from "@/scanner-images/egress-proxy/identity";

const MOST = 30;

/** The starts of paths, one on a line. Null: a line is no path. */
function prefixes(text: string): string[] | string {
  const lines = [...new Set(text.split(/[\n,]/).map((line) => line.trim()).filter((line) => line.length > 0))];
  const bad = lines.find((line) => !line.startsWith("/") || line === "/" || line.startsWith("//") || /[\s?#\\]/.test(line) || line.length > 200);
  if (bad !== undefined) return `"${bad.slice(0, 60)}" is not the start of a path. Each one starts with / and is more than that, without a question mark.`;
  if (lines.length > MOST) return `Use at most ${MOST} paths.`;
  return lines;
}

/**
 * What a person adds to, or takes from, the addresses that a signed-in attack request never goes to.
 * `may` lifts the list of names of level 2 and what the source says a sent form passes on (`sendReason`).
 * An address that says it signs out or deletes stays shut, and so does a route that the source says changes
 * something when it is only opened: neither can be opened here.
 */
export function readActiveRules(input: { never: string; may: string }): { ok: true; rules: ActiveRules | null } | { ok: false; error: string } {
  const [never, may] = [prefixes(input.never), prefixes(input.may)];
  if (typeof never === "string") return { ok: false, error: never };
  if (typeof may === "string") return { ok: false, error: may };
  const shut = may.find((one) => guardReason(one) !== null);
  if (shut !== undefined) return { ok: false, error: `"${shut.slice(0, 60)}" cannot be opened here: by its name it signs out, or deletes, cancels or refunds something.` };
  const both = may.find((one) => never.includes(one));
  if (both !== undefined) return { ok: false, error: `"${both.slice(0, 60)}" is on both lists.` };
  const rules: ActiveRules | null = never.length + may.length === 0 ? null : { ...(never.length > 0 ? { never } : {}), ...(may.length > 0 ? { may } : {}) };
  return { ok: true, rules };
}
