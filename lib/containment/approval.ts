import { createHash } from "node:crypto";
import type { ChangeTemplate } from "@/lib/runners/nuclei-reviewed";
import type { Scope } from "@/lib/scope";
import type { WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import type { RecoveryConfig } from "@/scanner-images/egress-proxy/recovery-rules";
import { type ApprovalInput, VALID_MINUTES } from "./approval-words";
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
}

export const planDigest = ({ baseUrl, scope, containerName, recipes, recovery, templates }: ChangePlan): string =>
  createHash("sha256")
    .update(canonical({ baseUrl, scope, containerName, recovery, recipes: [...recipes].sort((a, b) => (a.id < b.id ? -1 : 1)), templates: [...templates].sort((a, b) => (a.path < b.path ? -1 : 1)) }))
    .digest("hex");

export interface ChangeApproval {
  at: string;
  endsAt: string;
  /** Who said it, by id. */
  by: string;
  container: string;
  plan: string;
  fingerprint: string;
}

/** Why no change can be approved on what is known of the containment, or null. */
export function containmentProblem(containerName: string | null, known: Containment | null, now: Date): string | null {
  if (!containerName) return "no container is named for this target, so its containment cannot be checked";
  if (!known || known.container !== containerName) return "containment is not checked";
  if (!known.ok || !known.fingerprint) return "containment is not verified";
  return now.getTime() - new Date(known.at).getTime() > VALID_MINUTES * 60_000 ? `the check of the containment is older than ${VALID_MINUTES} minutes` : null;
}

/** Turn a yes into an approval, or say why it does not count. */
export function approve(input: ApprovalInput, now: { at: Date; by: string; plan: ChangePlan; containment: Containment | null }): { ok: true; value: ChangeApproval } | { ok: false; error: string } {
  const problem = containmentProblem(now.plan.containerName, now.containment, now.at);
  if (problem || !now.containment?.fingerprint || !now.plan.containerName) return { ok: false, error: `The changes were not approved: ${problem}.` };
  if (input.noRealData !== true || input.approved !== true) return { ok: false, error: "The changes were not approved: both boxes have to be ticked." };
  if (input.plan !== planDigest(now.plan) || input.fingerprint !== now.containment.fingerprint) return { ok: false, error: "The target, its recipes, its templates or its container changed after this was shown. Open it again and read what is there now." };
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
