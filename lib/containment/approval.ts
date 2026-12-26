import { createHash } from "node:crypto";
import type { ChangeTemplate } from "@/lib/runners/nuclei-reviewed";
import type { Scope } from "@/lib/scope";
import type { PaymentFlowConfig } from "@/scanner-images/egress-proxy/payment-rules";
import type { WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import type { RecoveryConfig } from "@/scanner-images/egress-proxy/recovery-rules";
import { type ApprovalInput, ONLY_IN_A_CONTAINER, VALID_MINUTES } from "./approval-words";
import { canonical, type Containment } from "./rules";

/**
 * A person's yes to the changes of one scan (ROADMAP, 3F). It is bound to what they were shown: the address, the
 * scope, the container, everything that will run, and the result of the check. Another one of these is another
 * question, and takes a new yes. It never stands in for the check, which the worker makes again. Pure.
 */

/** What would run, and where. */
export interface ChangePlan {
  baseUrl: string;
  scope: Scope;
  containerName: string | null;
  recipes: WriteRecipe[];
  recovery: RecoveryConfig | null;
  /** nuclei templates that make something new, or change what is there. Each with its class, the hash of its file and the words that were shown. */
  templates: ChangeTemplate[];
  /**
   * The payment checks (Phase 6B): their settings, and when those and the secrets of the stand-in were last saved.
   * No secret is here. Saving either again is another question, and takes a new yes. Absent or null: none.
   */
  payment?: { settings: PaymentFlowConfig; savedAt: string } | null;
  /** Level 3: when a person declared the target a test system outside Docker. Taking that back, or saying it again, is another question. Absent or null: not declared. */
  uncontained?: string | null;
}

/** A plan without payment checks gives the digest it gave before there were any. */
export const planDigest = ({ baseUrl, scope, containerName, recipes, recovery, templates, payment, uncontained }: ChangePlan): string =>
  createHash("sha256")
    .update(canonical({ baseUrl, scope, containerName, recovery, recipes: [...recipes].sort((a, b) => (a.id < b.id ? -1 : 1)), templates: [...templates].sort((a, b) => (a.path < b.path ? -1 : 1)), ...(payment ? { payment } : {}), ...(uncontained ? { uncontained } : {}) }))
    .digest("hex");

export interface ChangeApproval {
  at: string;
  endsAt: string;
  /** Who said it, by id. */
  by: string;
  container: string;
  plan: string;
  fingerprint: string;
  /**
   * Level 3: no container was checked. A person declared the target a test system outside Docker and said yes to
   * the write tests and the payment checks of this one scan. Nothing else that changes the target runs on it.
   */
  uncontained?: true;
}

/** What of a plan may run on a test system outside Docker: the write tests and the payment checks. */
export const runsOutside = (plan: Pick<ChangePlan, "recipes" | "payment">): boolean => plan.recipes.length > 0 || Boolean(plan.payment);

/** Why a step that needs a checked container does not run under this approval, or null. */
export const outsideRefusal = (approval: Pick<ChangeApproval, "uncontained"> | undefined): string | null => (approval?.uncontained ? `${ONLY_IN_A_CONTAINER}, and this target was approved as a test system outside Docker.` : null);

/** Why no change can be approved on what is known of the containment, or null. */
export function containmentProblem(containerName: string | null, known: Containment | null, now: Date): string | null {
  if (!containerName) return "no container is named for this target, so its containment cannot be checked";
  if (!known || known.container !== containerName) return "containment is not checked";
  if (!known.ok || !known.fingerprint) return "containment is not verified";
  return now.getTime() - new Date(known.at).getTime() > VALID_MINUTES * 60_000 ? `the check of the containment is older than ${VALID_MINUTES} minutes` : null;
}

/**
 * The same for the payment checks, which ask for more: the stand-in provider has to be in the group that was
 * checked, by the name of its container. So what the target calls a provider cannot be a real one.
 */
export function paymentContainmentProblem(config: Pick<PaymentFlowConfig, "provider">, containerName: string | null, known: Containment | null, now: Date): string | null {
  const problem = containmentProblem(containerName, known, now);
  if (problem) return problem;
  const host = URL.canParse(config.provider) ? new URL(config.provider).hostname.toLowerCase() : "";
  // By the name of its container, or by another name it answers to on a network of the group, as Docker Compose gives one.
  const container = known?.group.find((name) => name.toLowerCase() === host) ?? known?.names?.[host];
  if (host === "" || container === undefined || !known?.group.includes(container)) return `the stand-in provider ${host || "of the payment checks"} is not a container on a network of the target. Start it beside the target, and check the containment again`;
  return container === containerName ? "the stand-in provider is the target itself" : null;
}

/** Turn a yes into an approval, or say why it does not count. */
export function approve(input: ApprovalInput, now: { at: Date; by: string; plan: ChangePlan; containment: Containment | null }): { ok: true; value: ChangeApproval } | { ok: false; error: string } {
  // The payment checks ask for more of the containment. Where that is missing they are not run, and the yes still counts for the rest (check.ts, run-scan.ts).
  const problem = containmentProblem(now.plan.containerName, now.containment, now.at);
  if (problem || !now.containment?.fingerprint || !now.plan.containerName) {
    // Level 3: the one other way. Only where the target is declared, where the dialog said so, and for what may run there.
    if (!now.plan.uncontained || input.uncontained !== true) return { ok: false, error: `The changes were not approved: ${problem}.` };
    if (input.noRealData !== true || input.approved !== true) return { ok: false, error: "The changes were not approved: both boxes have to be ticked." };
    if (input.plan !== planDigest(now.plan)) return { ok: false, error: "The target, its recipes, its payment checks or its declaration changed after this was shown. Open it again and read what is there now." };
    if (!runsOutside(now.plan)) return { ok: false, error: "The changes were not approved: outside a container only write tests and payment checks run, and none is confirmed for this target." };
    return { ok: true, value: { at: now.at.toISOString(), endsAt: new Date(now.at.getTime() + VALID_MINUTES * 60_000).toISOString(), by: now.by, container: "", plan: input.plan, fingerprint: "", uncontained: true } };
  }
  // A container that was checked is never approved as if it were none.
  if (input.uncontained === true) return { ok: false, error: "The target is a container that was checked meanwhile. Open it again and read what is there now." };
  if (input.noRealData !== true || input.approved !== true) return { ok: false, error: "The changes were not approved: both boxes have to be ticked." };
  if (input.plan !== planDigest(now.plan) || input.fingerprint !== now.containment.fingerprint) return { ok: false, error: "The target, its recipes, its payment checks, its templates or its container changed after this was shown. Open it again and read what is there now." };
  return {
    ok: true,
    value: { at: now.at.toISOString(), endsAt: new Date(now.at.getTime() + VALID_MINUTES * 60_000).toISOString(), by: now.by, container: now.plan.containerName, plan: input.plan, fingerprint: input.fingerprint },
  };
}

/** Asked by the worker when the scan starts. Why the approval does not hold any more, or null. */
export function approvalProblem(approval: ChangeApproval | undefined, now: { at: Date; plan: ChangePlan | null }): string | null {
  if (!approval) return "Nobody approved changes for this scan.";
  if (!now.plan) return "The target has been removed.";
  if (now.at.getTime() > new Date(approval.endsAt).getTime()) return `The approval ended, because the scan waited longer than ${VALID_MINUTES} minutes.`;
  return approval.plan === planDigest(now.plan) ? null : "The target, its recipes, its recovery check or the reviewed templates were changed after the scan was approved.";
}

/** What the worker's own check says about an approval, or null. */
export function checkProblem(approval: Pick<ChangeApproval, "fingerprint">, found: Containment): string | null {
  if (!found.ok) {
    const first = found.checks.find((one) => !one.ok);
    return `Containment is not verified. ${first?.detail ?? "The check gave no result."}`;
  }
  return found.fingerprint === approval.fingerprint ? null : "The containers, networks or volumes of the target changed after this was approved.";
}
