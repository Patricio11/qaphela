import type { ScanConfig, TargetSnapshot } from "@/db/schema";
import { inScope, type Scope } from "@/lib/scope";
import type { WriteConfig } from "@/scanner-images/egress-proxy/ledger";
import { type RecoveryConfig, recoveryProblem } from "@/scanner-images/egress-proxy/recovery-rules";
import { isContainerName, isLocalHost, recipeProblem, recordPath, viewPath, type WriteRecipe, writesFor } from "@/scanner-images/egress-proxy/recipes";

/**
 * May a scan of this target create, change and delete its own test records (Rule 7)? One answer, asked
 * by the server when the scan is queued and again by the worker before it starts the proxy. The proxy
 * then checks the address and the recipes for itself. Pure.
 */

export interface WriteTarget {
  baseUrl: string;
  scope: Scope;
  disposableConfirmedAt: Date | null;
  /** The container that the target is. Then its name is an address too, and Docker says where that is. */
  containerName?: string | null;
  /** Level 3: when a person declared it a test system outside Docker. Then it need not be on this computer. */
  uncontainedAt?: Date | null;
}

export const NOT_DISPOSABLE = "The target is not marked as disposable.";
export const NOT_LOCAL = "Only a target on this computer, on a private network address or in a container that you name can be disposable.";

export const isLocalTarget = (target: Pick<WriteTarget, "baseUrl" | "scope" | "containerName">): boolean =>
  URL.canParse(target.baseUrl) && [new URL(target.baseUrl).hostname, ...target.scope.origins.map((o) => o.host)].every((host) => isLocalHost(host) || (Boolean(target.containerName) && isContainerName(host)));

/** Why nothing may be changed on this target, or null. */
export function disposableProblem(target: WriteTarget): string | null {
  if (!target.disposableConfirmedAt) return NOT_DISPOSABLE;
  return isLocalTarget(target) || target.uncontainedAt ? null : NOT_LOCAL;
}

/**
 * Is what this target sends by itself read while a scan runs (ROADMAP, Phase 8)? Only of a container that is
 * reached by its name and that a person marked as disposable. It only listens, so it needs no approval of its
 * own. Whether the networks of the container have a way out is asked when it starts (`startCapture`).
 */
export const readsTraffic = (target: Pick<WriteTarget, "baseUrl" | "containerName" | "disposableConfirmedAt">): boolean =>
  Boolean(target.disposableConfirmedAt && target.containerName) && URL.canParse(target.baseUrl) && !isLocalHost(new URL(target.baseUrl).hostname);

/**
 * Level 3 (ROADMAP 6C): is this a target whose changes run outside a container that Qaphela can check? Yes
 * where a person declared it a test system and it is not reached by the name of a container. A target that
 * is a container keeps every rule of a container, whatever was declared.
 */
export const isOutside = (target: Pick<WriteTarget, "baseUrl" | "scope" | "containerName" | "uncontainedAt">): boolean => {
  if (!target.uncontainedAt || !URL.canParse(target.baseUrl)) return false;
  return !(Boolean(target.containerName) && [new URL(target.baseUrl).hostname, ...target.scope.origins.map((origin) => origin.host)].every((host) => isContainerName(host)));
};

/** What is wrong with a recipe on this target: its shape, what is never done, and the scope. */
export function recipeProblemOn(target: Pick<WriteTarget, "baseUrl" | "scope">, recipe: WriteRecipe): string | null {
  const shape = recipeProblem(recipe);
  if (shape) return shape;
  const origin = new URL(target.baseUrl).origin;
  for (const path of [recipe.create.path, recipe.read.path, recipe.update?.path, recipe.remove?.path, ...(recipe.lookups ?? []).map((one) => one.path), recipe.formToken?.page, viewPath(recipe)]) {
    if (path !== undefined && path !== null && !inScope(target.scope, origin + recordPath(path, "1")).allowed) return `${path} is outside this target's path scope.`;
  }
  return null;
}

/** What is wrong with the recovery settings on this target. `signInNames`: whom the scan signs in as. None of them may lose its password. */
export function recoveryProblemOn(target: Pick<WriteTarget, "baseUrl" | "scope">, config: RecoveryConfig, signInNames: string[]): string | null {
  const shape = recoveryProblem(config);
  if (shape) return shape;
  if (signInNames.some((name) => [config.email, config.second].some((one) => one?.toLowerCase() === name.trim().toLowerCase()))) return "The scan signs in with this account. The recovery check changes its password, so it needs an account of its own.";
  const { origin } = new URL(target.baseUrl);
  if (new URL(config.mailbox).origin === origin) return "The mailbox is the target itself. Enter the address of the mailbox.";
  for (const path of [config.request.path, config.reset.path.replace("{token}", "1"), config.signIn.loginPath, config.signIn.checkPath]) {
    if (!inScope(target.scope, origin + path).allowed) return `${path} is outside this target's path scope.`;
  }
  return null;
}

/** With the keys in order: the database does not keep theirs. */
export const canonical = (value: unknown): string =>
  JSON.stringify(value, (_key, one: unknown) => (one && typeof one === "object" && !Array.isArray(one) ? Object.fromEntries(Object.entries(one).sort(([a], [b]) => (a < b ? -1 : 1))) : one));

export type WritePermission = { ok: true; writes: WriteConfig & { origin: string } } | { ok: false; reason: string };

/** What has changed about the target since the scan was queued, or null. */
export function targetProblem(snapshot: TargetSnapshot, target: WriteTarget | null): string | null {
  if (!snapshot.disposable) return "The target was not marked as disposable when the scan was queued.";
  if (!target) return "The target has been removed.";
  const problem = disposableProblem(target) ?? disposableProblem({ ...snapshot, disposableConfirmedAt: new Date(snapshot.disposable.confirmedAt), uncontainedAt: snapshot.uncontained ? new Date(snapshot.uncontained.at) : null });
  if (problem) return problem;
  if ((target.uncontainedAt?.toISOString() ?? null) !== (snapshot.uncontained?.at ?? null)) return "The declaration that this is a test system outside Docker was changed after the scan was queued.";
  if (target.disposableConfirmedAt?.toISOString() !== snapshot.disposable.confirmedAt) return "The disposable setting was changed after the scan was queued.";
  if ((target.containerName ?? undefined) !== snapshot.containerName) return "The container of the target was changed after the scan was queued.";
  return target.baseUrl !== snapshot.baseUrl || canonical(target.scope) !== canonical(snapshot.scope) ? "The address or the scope of the target was changed after the scan was queued." : null;
}

/** The same for the recovery check. Returns why it may not run, or null. */
export function recoveryRefusal(queued: { snapshot: TargetSnapshot; config: ScanConfig }, now: { target: WriteTarget | null; confirmed: RecoveryConfig | null; signInNames: string[] }): string | null {
  const { recovery } = queued.config;
  const changed = targetProblem(queued.snapshot, now.target);
  if (changed || !now.target) return changed;
  if (!recovery) return "No recovery check was confirmed when the scan was queued.";
  if (!now.confirmed || canonical(now.confirmed) !== canonical(recovery)) return "The recovery settings were changed or removed after the scan was queued.";
  return recoveryProblemOn(now.target, recovery, now.signInNames);
}

/** Compare what the scan was queued with and what is true now. Whatever changed in between takes the permission away. */
export function writePermission(queued: { snapshot: TargetSnapshot; config: ScanConfig }, now: { target: WriteTarget | null; confirmed: WriteRecipe[] }): WritePermission {
  const no = (reason: string): WritePermission => ({ ok: false, reason });
  const { snapshot, config } = queued;
  const { target } = now;
  const changed = targetProblem(snapshot, target);
  if (changed || !target) return no(changed ?? "The target has been removed.");
  const recipes = config.writeRecipes ?? [];
  if (recipes.length === 0) return no("No write recipe was confirmed when the scan was queued.");
  for (const recipe of recipes) {
    if (!now.confirmed.some((one) => one.id === recipe.id && canonical(one) === canonical(recipe))) return no(`The recipe "${recipe.name}" was changed or removed after the scan was queued.`);
    const bad = recipeProblemOn(target, recipe);
    if (bad) return no(`The recipe "${recipe.name}" cannot be used. ${bad}`);
  }
  return { ok: true, writes: { recipes, maxWrites: writesFor(recipes.length), origin: new URL(target.baseUrl).origin, ...(isOutside(target) ? { outside: true as const } : {}) } };
}
