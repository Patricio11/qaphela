import type { AccessCell, AccessRule, Expectation, Outcome } from "@/lib/engine/access";
import { isAdminRoute, isElevated, type RoleReport } from "@/lib/engine/roles";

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

export interface AccountView extends RoleReport {
  opened: number;
  refused: number;
  /** Routes that opened for this account and for nobody else. */
  alone: string[];
  /** What a person should look at. Null: nothing. */
  question: string | null;
  /** It may do more than others and needs no second step to sign in. For a person to judge, and no finding. */
  secondStep: string | null;
}

const LOOKS = { elevated: "an administrator", ordinary: "an ordinary account" } as const;

/** What one account reached, beside its role. Not its permissions: a scan shows only what opened. */
export function accountView(report: RoleReport, rows: { route: string; cells: AccessCell[] }[]): AccountView {
  const mine = rows.flatMap((row) => row.cells.filter((cell) => cell.subject === report.id).map((cell) => ({ route: row.route, cell, row })));
  const opened = mine.filter(({ cell }) => cell.outcome === "allowed");
  const refused = mine.filter(({ cell }) => cell.outcome === "refused");
  const alone = opened.filter(({ row }) => row.cells.every((cell) => cell.subject === report.id || cell.outcome !== "allowed")).map(({ route }) => route);
  const { role, likely } = report;
  const declared = role === "" ? null : isElevated(role) ? "elevated" : "ordinary";
  const admin = mine.filter(({ route, cell }) => isAdminRoute(route) && cell.outcome !== "untested");
  let question: string | null = null;
  if (declared === null && likely === null) question = "No role is set, and nothing shows what this account is. What it reads of others waits for a decision. Set its role to have that judged.";
  else if (declared === null && likely === "elevated") question = "No role is set, and it looks like an administrator. What it reads of others waits for a decision. Set its role if that is right.";
  else if (declared === null) question = "No role is set. It looks like an ordinary account and was judged as one. Set its role if that is right.";
  else if (likely !== null && likely !== declared) question = `Its role is given as "${role}", but it looks like ${LOOKS[likely]}. The role you gave was used. Check it.`;
  else if (declared === "elevated" && admin.length > 0 && admin.every(({ cell }) => cell.outcome === "refused")) question = `Its role is given as "${role}", but every administration page refused it. Check the role.`;
  const elevated = declared === "elevated" || (declared === null && likely === "elevated");
  const secondStep = report.passwordOnly && elevated ? `It ${declared ? "is given as" : "looks like"} an administrator's account and signed in with its password alone. Decide whether such an account should need a second step.` : null;
  return { ...report, opened: opened.length, refused: refused.length, alone, question, secondStep };
}
