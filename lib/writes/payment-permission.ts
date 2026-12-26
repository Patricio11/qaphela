import type { ScanConfig, TargetSnapshot } from "@/db/schema";
import { inScope } from "@/lib/scope";
import { type PaymentFlowConfig, paymentPaths, paymentProblem } from "@/scanner-images/egress-proxy/payment-rules";
import { isContainerName } from "@/scanner-images/egress-proxy/recipes";
import { canonical, disposableProblem, isOutside, targetProblem, type WriteTarget } from "./permission";

/**
 * May the payment checks run on this target (ROADMAP.md, Phase 6B)? The rule comes first: no real money
 * can move. So the answer is yes only where all of this holds, and each part is asked more than once:
 * when the settings are confirmed, when a scan is offered and queued, and by the worker before the step.
 *
 *   - the target is marked as disposable;
 *   - the target is a container that is reached by its name, and not an address or this computer;
 *   - Qaphela checked its containment: every network is internal and nothing leads out;
 *   - the stand-in provider is a container on a network of the target, so that what the target calls a
 *     provider cannot be a real one, whatever its settings say.
 *
 * A setting called "sandbox" or "test mode" is no part of this, and is never asked for. Pure.
 *
 * Level 3 (ROADMAP 6C) is the one other way: a target that a person declared a test system outside Docker.
 * There nothing of the containment can be checked, and the page says so. What still holds: the stand-in is
 * on this computer or on a private network address, where no real provider is, the test card is sent to the
 * stand-in and to nothing else, and no forged message is sent before an honest payment went through the
 * stand-in. A target that is set to a real provider therefore fails that first payment, and the checks stop.
 */

export const NOT_A_CONTAINER = "The payment checks run only on a target that is a container, reached by the name of that container. Name the container of the target, and enter its address as http://, that name and a port.";
export const ONLY_DISPOSABLE = "The payment checks run only on a disposable target.";

/** Is the target reached by the name of its container, and by nothing else? */
/** Where the payment checks may run: in a container, or on a declared test system outside Docker. Null: here. */
export const placeProblem = (target: Pick<WriteTarget, "baseUrl" | "scope" | "containerName" | "uncontainedAt">): string | null => (isOutside(target) ? null : containerProblem(target));

export function containerProblem(target: Pick<WriteTarget, "baseUrl" | "scope" | "containerName">): string | null {
  if (!target.containerName || !URL.canParse(target.baseUrl)) return NOT_A_CONTAINER;
  const hosts = [new URL(target.baseUrl).hostname, ...target.scope.origins.map((origin) => origin.host)];
  return hosts.every((host) => isContainerName(host)) ? null : NOT_A_CONTAINER;
}

/** The identities of a target, as far as these settings ask. */
export interface KnownIdentity {
  id: string;
  enabled: boolean;
}

/** What is wrong with the settings on this target: their shape, the target itself, the scope and the identities. */
export function paymentProblemOn(target: WriteTarget, config: PaymentFlowConfig, identities: readonly KnownIdentity[]): string | null {
  const closed = disposableProblem(target);
  if (closed) return `${closed} ${ONLY_DISPOSABLE}`;
  const outside = isOutside(target);
  const shape = paymentProblem(config, { outside });
  if (shape) return shape;
  const loose = placeProblem(target);
  if (loose) return loose;
  const { origin, hostname } = new URL(target.baseUrl);
  const provider = new URL(config.provider);
  if (provider.hostname.toLowerCase() === hostname.toLowerCase() || [hostname, ...target.scope.origins.map((one) => one.host)].some((host) => host.toLowerCase() === provider.hostname.toLowerCase())) return "The stand-in provider is the target itself. Enter the address of the stand-in.";
  if (target.containerName?.toLowerCase() === provider.hostname.toLowerCase()) return "The stand-in provider is the target itself. Enter the address of the stand-in.";
  for (const path of paymentPaths(config)) {
    if (!inScope(target.scope, origin + path).allowed) return `${path} is outside this target's path scope.`;
  }
  const known = (id: string) => identities.some((one) => one.id === id && one.enabled);
  if (!known(config.owner)) return "The identity that buys is not an enabled identity of this target.";
  if (config.other !== undefined && !known(config.other)) return "The second identity is not an enabled identity of this target.";
  return null;
}

/** The way to a target that is a container, as far as this asks (lib/containment/verify.ts). */
export interface KnownRoute {
  ip: string;
  /** Every name on the networks of the target, and where it is. */
  names: Record<string, string>;
}

/** Why the stand-in is not where it has to be, as Docker says now, or null. */
export function standInProblem(config: Pick<PaymentFlowConfig, "provider">, route: KnownRoute | null): string | null {
  if (!route) return "The target is not a container that was checked.";
  const host = new URL(config.provider).hostname.toLowerCase();
  const at = route.names[host];
  if (at === undefined) return `The stand-in provider ${host} is not on a network of the target.`;
  return at === route.ip ? "The stand-in provider is the target itself." : null;
}

/**
 * Asked by the worker before the step. Compare what the scan was queued with and what is true now: whatever
 * changed in between takes the permission away. Returns why the checks may not run, or null. That the
 * approval still holds, and the containment with it, is asked apart (lib/containment/approval.ts).
 */
export function paymentRefusal(
  queued: { snapshot: TargetSnapshot; config: ScanConfig },
  now: { target: WriteTarget | null; confirmed: PaymentFlowConfig | null; identities: readonly KnownIdentity[]; route: KnownRoute | null },
): string | null {
  const { paymentFlow } = queued.config;
  const changed = targetProblem(queued.snapshot, now.target);
  if (changed || !now.target) return changed ?? "The target has been removed.";
  if (!paymentFlow) return "No payment check was confirmed when the scan was queued.";
  if (!queued.config.approval) return "Nobody approved the payment checks for this scan.";
  if (!now.confirmed || canonical(now.confirmed) !== canonical(paymentFlow)) return "The settings of the payment checks were changed or removed after the scan was queued.";
  // Outside a container Docker knows nothing of the stand-in: where it is was checked by its address, and the proxy checks that again.
  return paymentProblemOn(now.target, paymentFlow, now.identities) ?? (isOutside(now.target) ? null : standInProblem(paymentFlow, now.route));
}
