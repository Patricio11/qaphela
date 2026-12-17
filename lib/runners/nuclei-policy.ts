import type { Profile } from "@/lib/engine/types";
import { isLocalHost } from "@/scanner-images/egress-proxy/recipes";

/**
 * Which nuclei templates may run against which target (ROADMAP, 3F). One answer, asked when a scan is
 * queued, by the worker before it runs them, and for what the proxy lets through. Pure.
 *
 * It starts from no. A template runs because a person decided what it does, for exactly this file. Neither the
 * profile, the address, the disposable setting nor a tag of nuclei's can stand in for that.
 */

export const TEMPLATE_CLASSES = ["read-only", "additive", "state-modifying", "never"] as const;
export type TemplateClass = (typeof TEMPLATE_CLASSES)[number];

/** Those that change the target, and so run only in the controlled change step. */
export const CHANGE_CLASSES = ["additive", "state-modifying"] as const satisfies readonly TemplateClass[];
export type ChangeClass = (typeof CHANGE_CLASSES)[number];

/**
 * "uat" is what an operator says, "contained" is what Qaphela checked. `targetKind` never
 * answers with either, because an address proves neither. "contained" is asked for by `selectChanges` only, for
 * the step that runs behind the check and a person's yes. No step runs anything for "uat" yet.
 */
export type TargetKind = "public" | "private" | "this-computer" | "uat" | "contained";

/** What was decided about one template. Null: nobody has reviewed it. `current`: the file is still the one that was read. */
export type Decided = { class: TemplateClass; current: boolean; standard: boolean; uat?: boolean } | null;

/** "approval": only in the controlled change step, with a person's yes for that one scan. It runs additive templates, and state-modifying ones on a contained target only (lib/scan/tools/change-templates.ts). */
export type Verdict = { decision: "run" | "approval" | "blocked"; reason: string };

const blocked = (reason: string): Verdict => ({ decision: "blocked", reason });

export function templatePolicy(decided: Decided, target: TargetKind, profile: Profile): Verdict {
  if (!decided) return blocked("nobody has reviewed it");
  if (!decided.current) return blocked("the file is not the one that was reviewed");
  switch (decided.class) {
    case "read-only":
      if (profile === "recon" || (profile === "standard" && !decided.standard)) return blocked("it is not part of this profile");
      return { decision: "run", reason: "a person reviewed it as only reading" };
    case "additive":
      if (target === "contained") return { decision: "approval", reason: "it makes something new on the target" };
      if (target === "uat" && decided.uat === true) return { decision: "approval", reason: "it makes something new on the target, and was reviewed as fit for a test system" };
      return blocked("it makes something new on the target");
    case "state-modifying":
      return target === "contained" ? { decision: "approval", reason: "it changes or deletes something on the target" } : blocked("it changes or deletes something on the target");
    case "never":
      return blocked("it does something that Qaphela never does");
    default:
      return blocked("its class is not known");
  }
}

const THIS_COMPUTER = /^(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)$/i;

/** Only what the address says. It is no proof of anything, and the table treats the three alike. */
export function targetKind(hosts: string[]): TargetKind {
  if (hosts.length > 0 && hosts.every((host) => THIS_COMPUTER.test(host))) return "this-computer";
  return hosts.length > 0 && hosts.every(isLocalHost) ? "private" : "public";
}
