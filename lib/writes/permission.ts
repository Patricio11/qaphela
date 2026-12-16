import type { ScanConfig, TargetSnapshot } from "@/db/schema";
import { inScope, type Scope } from "@/lib/scope";
import type { WriteConfig } from "@/scanner-images/egress-proxy/ledger";
import { isLocalHost, MOST_WRITES, recipeProblem, recordPath, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";

/**
 * May a scan of this target create, change and delete its own test records (Rule 7)? One answer, asked
 * by the server when the scan is queued and again by the worker before it starts the proxy. The proxy
 * then checks the address and the recipes for itself. Pure.
 */

export interface WriteTarget {
  baseUrl: string;
  scope: Scope;
  disposableConfirmedAt: Date | null;
}

export const NOT_DISPOSABLE = "The target is not marked as disposable.";
export const NOT_LOCAL = "Only a target on this computer or on a private network address can be disposable.";

export const isLocalTarget = (target: Pick<WriteTarget, "baseUrl" | "scope">): boolean =>
  URL.canParse(target.baseUrl) && [new URL(target.baseUrl).hostname, ...target.scope.origins.map((o) => o.host)].every(isLocalHost);

/** Why nothing may be changed on this target, or null. */
export function disposableProblem(target: WriteTarget): string | null {
  if (!target.disposableConfirmedAt) return NOT_DISPOSABLE;
  return isLocalTarget(target) ? null : NOT_LOCAL;
}

/** What is wrong with a recipe on this target: its shape, what is never done, and the scope. */
export function recipeProblemOn(target: Pick<WriteTarget, "baseUrl" | "scope">, recipe: WriteRecipe): string | null {
  const shape = recipeProblem(recipe);
  if (shape) return shape;
  const origin = new URL(target.baseUrl).origin;
  for (const path of [recipe.create.path, recipe.read.path, recipe.update?.path, recipe.remove?.path]) {
    if (path !== undefined && !inScope(target.scope, origin + recordPath(path, "1")).allowed) return `${path} is outside this target's path scope.`;
  }
  return null;
}

/** With the keys in order: the database does not keep theirs. */
const canonical = (value: unknown): string =>
  JSON.stringify(value, (_key, one: unknown) => (one && typeof one === "object" && !Array.isArray(one) ? Object.fromEntries(Object.entries(one).sort(([a], [b]) => (a < b ? -1 : 1))) : one));

export type WritePermission = { ok: true; writes: WriteConfig & { origin: string } } | { ok: false; reason: string };

/** Compare what the scan was queued with and what is true now. Whatever changed in between takes the permission away. */
export function writePermission(queued: { snapshot: TargetSnapshot; config: ScanConfig }, now: { target: WriteTarget | null; confirmed: WriteRecipe[] }): WritePermission {
  const no = (reason: string): WritePermission => ({ ok: false, reason });
  const { snapshot, config } = queued;
  const { target } = now;
  if (!snapshot.disposable) return no("The target was not marked as disposable when the scan was queued.");
  if (!target) return no("The target has been removed.");
  const problem = disposableProblem(target) ?? disposableProblem({ ...snapshot, disposableConfirmedAt: new Date(snapshot.disposable.confirmedAt) });
  if (problem) return no(problem);
  if (target.disposableConfirmedAt?.toISOString() !== snapshot.disposable.confirmedAt) return no("The disposable setting was changed after the scan was queued.");
  if (target.baseUrl !== snapshot.baseUrl || canonical(target.scope) !== canonical(snapshot.scope)) return no("The address or the scope of the target was changed after the scan was queued.");
  const recipes = config.writeRecipes ?? [];
  if (recipes.length === 0) return no("No write recipe was confirmed when the scan was queued.");
  for (const recipe of recipes) {
    if (!now.confirmed.some((one) => one.id === recipe.id && canonical(one) === canonical(recipe))) return no(`The recipe "${recipe.name}" was changed or removed after the scan was queued.`);
    const bad = recipeProblemOn(target, recipe);
    if (bad) return no(`The recipe "${recipe.name}" cannot be used. ${bad}`);
  }
  return { ok: true, writes: { recipes, maxWrites: MOST_WRITES, origin: new URL(target.baseUrl).origin } };
}
