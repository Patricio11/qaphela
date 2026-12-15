import type { AccessCell, AccessRule, Expectation, Outcome } from "@/lib/engine/access";

/** What the access table says. Pure: words for what happened, and whether that is what a person decided. */

export const OUTCOME_WORD: Record<Outcome, string> = { allowed: "Allowed", withheld: "Withheld", refused: "Refused", untested: "Not tested" };
export const EXPECTED_WORD: Record<Expectation, string> = { refuse: "Refuse", limited: "Open, without private values", allow: "Allow" };

export type CellState = "unexpected" | "expected" | "undecided";

/** `decided`: the rule as it is now, which can be newer than the scan. */
export function cellState(cell: Pick<AccessCell, "outcome" | "finding">, decided: Expectation | null): CellState {
  if (decided === "allow") return cell.outcome === "refused" ? "unexpected" : "expected";
  if (cell.finding) return "unexpected";
  if (decided === null) return "undecided";
  if (cell.outcome === "untested") return "undecided";
  return decided === "refuse" && cell.outcome === "allowed" ? "unexpected" : "expected";
}

/** Opens where Qaphela would expect a refusal, or where it cannot tell, and nobody has said which it is. */
export const needsDecision = (cell: AccessCell, decided: Expectation | null) => decided === null && cell.outcome === "allowed" && cell.finding === null && (cell.proposed !== "allow" || cell.foreign === true);

export const ruleOf = (rules: AccessRule[], route: string, subject: string | null): Expectation | null => rules.find((rule) => rule.route === route && rule.subject === subject)?.expected ?? null;

/** What needs a person first: findings, then records that more than their owner can open, then other open questions, then the rest by address. */
export function rowRank(cells: AccessCell[], route: string, rules: AccessRule[]): number {
  if (cells.some((cell) => cellState(cell, ruleOf(rules, route, cell.subject)) === "unexpected")) return 0;
  const open = cells.filter((cell) => needsDecision(cell, ruleOf(rules, route, cell.subject)));
  return open.some((cell) => cell.foreign) ? 1 : open.length > 0 ? 2 : 3;
}
