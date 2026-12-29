import type { Profile } from "@/lib/engine/types";

/**
 * Send less (ROADMAP, Phase 5): how many requests one scan may send to its target. The egress proxy
 * counts them and refuses the one over the limit, so no tool can go past it.
 *
 * The defaults are ceilings, set above what a scan of each profile was seen to send: a scan that works
 * as it should never meets them. Of the scans stored on 2026-12-19 the largest sent 1,010 requests on
 * Recon, 8,168 on Standard and 24,533 on Deep. A target can be given a limit of its own, lower or higher.
 */
export const DEFAULT_BUDGET: Record<Profile, number> = { recon: 2_000, standard: 12_000, deep: 40_000 };

export const BUDGET_MIN = 100;
export const BUDGET_MAX = 1_000_000;

/** The limit of a scan: the target's own, or the one of its profile. */
export const budgetFor = (profile: Profile, own: number | null | undefined): number => own ?? DEFAULT_BUDGET[profile];

/** What a person typed into the field: null for an empty one, a message for what is no limit. */
export function readBudget(typed: string | undefined): { value: number | null } | { error: string } {
  const text = (typed ?? "").trim().replace(/[ ,]/g, "");
  if (text === "") return { value: null };
  if (!/^\d{1,9}$/.test(text)) return { error: "Enter a whole number, or leave it empty for the limit of the profile." };
  const value = Number(text);
  if (value < BUDGET_MIN || value > BUDGET_MAX) return { error: `Enter a number from ${BUDGET_MIN} to ${BUDGET_MAX.toLocaleString("en-US")}.` };
  return { value };
}

/** Steps that send nothing to the target: they read the source folder, what the scan has stored, or what the target itself sent. They run when the budget is used up. */
export const SENDS_NOTHING = new Set(["syft", "trivy", "trivy-image", "osv-scanner", "gitleaks", "opengrep", "routes", "exposure", "traffic"]);

export const BUDGET_SKIP = (limit: number) => `Not run: the scan had sent the ${limit.toLocaleString("en-US")} requests it may send to this target. The target was not checked for what this step looks for.`;
