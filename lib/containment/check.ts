import { randomUUID } from "node:crypto";
import { and, eq } from "drizzle-orm";
import type Docker from "dockerode";
import type { Db } from "@/db/client";
import { targets } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { cleanupScan } from "@/lib/docker/run";
import { type ChangeTemplate, selectChanges } from "@/lib/runners/nuclei-reviewed";
import { confirmedPayment } from "@/lib/writes/payment";
import { confirmedRecovery } from "@/lib/writes/recovery";
import { fullStop } from "@/lib/writes/change-words";
import { confirmedRecipes } from "@/lib/writes/store";
import { paymentTests } from "@/scanner-images/egress-proxy/payment-rules";
import { viewPath } from "@/scanner-images/egress-proxy/recipes";
import { type RecoveryConfig, waitedMinutes, WRONG_CODES } from "@/scanner-images/egress-proxy/recovery-rules";
import { type ChangePlan, containmentProblem, paymentContainmentProblem, planDigest, runsOutside } from "./approval";
import { ONLY_IN_A_CONTAINER } from "./approval-words";
import type { Containment } from "./rules";
import { verifyContainment } from "./verify";

/** A person asks for the check from the page of a target. The worker does it and keeps the outcome with the target. */
export async function runContainmentCheck({ db, clock, docker }: { db: Db; clock: Clock; docker: Docker }, targetId: string): Promise<void> {
  const [target] = await db.select().from(targets).where(eq(targets.id, targetId)).limit(1);
  if (!target) return;
  const container = target.containerName;
  if (!container) return void (await db.update(targets).set({ containmentRequestedAt: null }).where(eq(targets.id, targetId)));
  const runId = randomUUID();
  try {
    const containment = await verifyContainment(docker, { container, baseUrl: target.baseUrl, runId, now: clock.now() });
    // Only if it is still the same question: the target can have been edited meanwhile.
    const kept = await db
      .update(targets)
      .set({ containment, containmentRequestedAt: null })
      .where(and(eq(targets.id, targetId), eq(targets.containerName, container), eq(targets.baseUrl, target.baseUrl)))
      .returning({ id: targets.id });
    if (kept.length === 0) return void (await db.update(targets).set({ containmentRequestedAt: null }).where(eq(targets.id, targetId)));
    await logAction(db, clock, {
      action: "target.containment_checked",
      subjectType: "target",
      subjectId: targetId,
      projectId: target.projectId,
      detail: { container, baseUrl: target.baseUrl, verified: containment.ok, group: containment.group, failed: containment.checks.filter((one) => !one.ok).map((one) => one.id), fingerprint: containment.fingerprint },
    });
  } finally {
    await cleanupScan(runId, docker).catch((error) => console.error("[containment] cleanup", error));
  }
}

type Target = typeof targets.$inferSelect;

/** What a scan of this target would change, if a person approves it. */
export async function changePlanOf(db: Db, target: Target): Promise<ChangePlan> {
  const disposable = target.disposableConfirmedAt !== null;
  const [recipes, recovery, payment] = await Promise.all([disposable ? confirmedRecipes(db, target.id) : [], disposable ? confirmedRecovery(db, target.id) : null, disposable ? confirmedPayment(db, target.id) : null]);
  return { baseUrl: target.baseUrl, scope: target.scope, containerName: target.containerName, recipes, recovery, templates: disposable ? selectChanges(target.profile) : [], ...(payment ? { payment } : {}), ...(target.uncontainedAt ? { uncontained: target.uncontainedAt.toISOString() } : {}) };
}

/** What the dialog shows before a scan that may change something. Plain data, for the browser. */
export interface ChangeOffer {
  plan: string;
  fingerprint: string;
  baseUrl: string;
  container: string;
  group: string[];
  checkedAt: string;
  checks: Containment["checks"];
  /** `modifies`: it changes or deletes what is already on the target. It is shown apart, and what it does there is not undone. */
  tests: { name: string; what: string; leaves: string; modifies?: string }[];
  /** What a person confirmed for this target and this scan will not run, with the reason. The yes is for the rest. */
  notRun?: { name: string; why: string }[];
  /** Level 3: no container was checked. The target is a test system outside Docker, as a person declared it at this time. */
  uncontained?: string;
}

export const recoveryLeaves = (recovery: RecoveryConfig): string =>
  `${recovery.token.place === "code" ? `Tries up to ${recovery.wrongCodes ?? WRONG_CODES} wrong codes. ` : ""}The new passwords are thrown away.${recovery.lifetimeMinutes !== undefined && waitedMinutes(recovery) === 0 ? " One token stays unused in the test mailbox, for a later scan to try." : ""}`;

/** In the words of its class. One that changes what is there is never described as one that only adds. */
export function templateWords(one: ChangeTemplate): Pick<ChangeOffer["tests"][number], "what" | "leaves" | "modifies"> {
  const reviewed = `${one.reviewer} reviewed it on ${one.date}: ${fullStop(one.reason)}`;
  if (one.class === "state-modifying")
    return {
      what: `Uses the flaw it looks for, and so changes or deletes something that is already on a target that has it. ${reviewed}`,
      modifies: fullStop(one.leaves),
      leaves: "Qaphela does not revert this automatically. You have to put back what was there yourself.",
    };
  return { what: `Uses the flaw it looks for, and so makes something new on a target that has it. ${reviewed}`, leaves: `It leaves: ${fullStop(one.leaves)} Qaphela does not remove it.` };
}

/** What the payment checks do, for the person who approves them. Never a secret, and of the card only its last four digits. */
export function paymentWords(settings: NonNullable<ChangePlan["payment"]>["settings"], outside = false): ChangeOffer["tests"][number] {
  return {
    name: "Payment checks",
    what: `Makes orders and pays for them at the stand-in provider ${settings.provider}, with the test card that ends in ${settings.card.slice(-4)}. ${outside ? "The test card is sent to the stand-in and to nothing else, and nothing more is sent unless a first honest payment went through the stand-in. Whether this system itself is set to call another provider cannot be checked here: look at its settings before you say yes." : "No real card is used and no real money moves."} It tries: ${paymentTests(settings).join("; ")}.`,
    leaves: "The orders, payments, refunds and vouchers it makes stay on the target and in the stand-in. Qaphela does not remove them.",
  };
}

/**
 * `offer`: ask the person. `why`: there is something to run, and this is why it cannot. Null: there is nothing to run.
 * `steps`: for a retest, the steps it runs. Only their tests are shown, because only they run. The yes is still bound
 * to everything a scan of the target would change, so a change to any of it ends the approval.
 */
export async function changeOffer(db: Db, target: Target, now: Date, steps?: string[]): Promise<{ offer: ChangeOffer } | { why: string } | null> {
  const whole = await changePlanOf(db, target);
  const plan = steps ? { ...whole, recipes: steps.includes("writes") ? whole.recipes : [], recovery: steps.includes("recovery") ? whole.recovery : null, templates: steps.includes("change-templates") ? whole.templates : [], payment: steps.includes("payment-flow") ? whole.payment : null } : whole;
  if (plan.recipes.length === 0 && !plan.recovery && plan.templates.length === 0 && !plan.payment) return null;
  const why = containmentProblem(target.containerName, target.containment, now);
  const { containment } = target;
  const recipeTests = plan.recipes.map((one) => ({
    name: one.name,
    what: `Creates test records with ${one.create.method} ${one.create.path}${one.create.file ? `, each with a small ${one.create.file.kind} file` : ""}, and tries to read, change and delete them as others.${viewPath(one) ? ` One more record holds a harmless mark for a browser in its text, and its owner loads ${viewPath(one)} in a browser to see whether the page shows the text as text.` : ""}`,
    leaves: one.remove ? "Removes them at the end, and looks whether they are gone." : "Cannot remove them. They stay, and are listed for you.",
  }));
  if (why || !containment?.fingerprint) {
    // Level 3: a declared test system outside Docker. Nothing was checked, and the offer says so. Only the write tests and the payment checks.
    if (!target.uncontainedAt) return { why: why ?? "containment is not verified" };
    if (!runsOutside(plan)) return { why: `${why ?? "containment is not verified"}. On a test system outside Docker only write tests and payment checks run, and none is confirmed here` };
    const left = [
      ...(plan.recovery ? [{ name: "Account recovery", why: `${ONLY_IN_A_CONTAINER}.` }] : []),
      ...(plan.templates.length > 0 ? [{ name: `${plan.templates.length} nuclei template(s) that change the target`, why: `${ONLY_IN_A_CONTAINER}.` }] : []),
    ];
    return {
      offer: {
        plan: planDigest(whole),
        // No container, so nothing to bind to but the plan, which holds the declaration.
        fingerprint: planDigest(whole),
        baseUrl: target.baseUrl,
        container: "",
        group: [],
        checkedAt: "",
        checks: [],
        uncontained: target.uncontainedAt.toISOString(),
        tests: [...recipeTests, ...(plan.payment ? [paymentWords(plan.payment.settings, true)] : [])],
        ...(left.length > 0 ? { notRun: left } : {}),
      },
    };
  }
  // The payment checks ask for more: the stand-in has to be in the group that was checked. Without that they are left out, and said to be.
  const noPayment = plan.payment ? paymentContainmentProblem(plan.payment.settings, target.containerName, containment, now) : null;
  if (noPayment && plan.recipes.length === 0 && !plan.recovery && plan.templates.length === 0) return { why: noPayment };
  return {
    offer: {
      plan: planDigest(whole),
      fingerprint: containment.fingerprint,
      baseUrl: target.baseUrl,
      container: containment.container,
      group: containment.group,
      checkedAt: containment.at,
      checks: containment.checks,
      tests: [
        ...recipeTests,
        ...(plan.payment && !noPayment ? [paymentWords(plan.payment.settings)] : []),
        ...(plan.recovery ? [{ name: "Account recovery", what: `Resets the password of ${[plan.recovery.email, plan.recovery.second].filter(Boolean).join(" and ")}.`, leaves: recoveryLeaves(plan.recovery) }] : []),
        ...plan.templates.map((one) => ({
          name: `nuclei template ${one.id}`,
          ...templateWords(one),
        })),
      ],
      ...(noPayment ? { notRun: [{ name: "Payment checks", why: `They will not run in this scan: ${noPayment}.` }] } : {}),
    },
  };
}
