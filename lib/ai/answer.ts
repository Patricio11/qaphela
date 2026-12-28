import { z } from "zod";
import { redactSecrets } from "@/lib/engine/redact";
import { maskSensitive } from "@/lib/engine/sensitive";
import { type AiNote, type AiSentence, SEVERITIES } from "@/lib/engine/types";
import { type Brief, idsOf, SOURCE_ID } from "./brief";
import { patchFits } from "./patch";

/**
 * What the AI layer may answer about one finding, and the check that every answer goes through before
 * anything is stored (ROADMAP.md, Phase 7; Rule 5). Pure.
 *
 * The form is closed: there is no field for a finding, an address to scan or an action, so an answer
 * cannot make a finding, name another one or ask for anything to be done. A sentence that names no
 * evidence, or evidence that the model was not given, refuses the whole answer: half an answer whose
 * weak sentences were dropped would read as if the rest had been checked.
 */

const Sentence = z.strictObject({ text: z.string().min(1).max(600), evidence: z.array(z.string().max(8)).min(1).max(8) });
const Sentences = z.array(Sentence).max(12);

export const REACHABILITY = ["reachable", "cleaned", "unclear"] as const;

export const Answer = z.strictObject({
  explained: Sentences,
  reproduce: Sentences,
  fix: Sentences,
  severity: z.strictObject({ suggested: z.enum(SEVERITIES), why: z.array(Sentence).min(1).max(4) }).nullable(),
  reachability: z.strictObject({ verdict: z.enum(REACHABILITY), why: z.array(Sentence).min(1).max(4) }).nullable(),
  check: Sentences,
  patch: z.strictObject({ diff: z.string().min(1).max(4000), evidence: z.array(z.string().max(8)).min(1).max(8) }).nullable(),
});
export type Answer = z.infer<typeof Answer>;

export type Accepted = { ok: true; note: Pick<AiNote, "explained" | "reproduce" | "fix" | "severity" | "reachability" | "check" | "patch" | "patchLeft" | "evidence"> } | { ok: false; why: string };

/** A long dash never reaches a page (the house rule holds for what a model writes too). */
const tidy = (text: string) => maskSensitive(redactSecrets(text)).replace(/\s*[\u2013\u2014]\s*/g, ", ").trim();

export function acceptAnswer(raw: unknown, brief: Brief): Accepted {
  const parsed = Answer.safeParse(raw);
  if (!parsed.success) return { ok: false, why: "The answer does not have the form that was asked for, so nothing of it was kept." };
  const known = new Set(idsOf(brief));
  const answer = parsed.data;
  const all: AiSentence[] = [...answer.explained, ...answer.reproduce, ...answer.fix, ...(answer.severity?.why ?? []), ...(answer.reachability?.why ?? []), ...answer.check];
  const loose = all.find((one) => one.evidence.some((id) => !known.has(id)));
  if (loose) return { ok: false, why: "A sentence of the answer names evidence that the model was not given, so nothing of it was kept." };
  if (answer.explained.length === 0) return { ok: false, why: "The answer explains nothing, so nothing of it was kept." };
  // A judgement about the code without having seen the code is no judgement.
  if (answer.reachability && !answer.reachability.why.every((one) => one.evidence.includes(SOURCE_ID))) return { ok: false, why: "The answer judges the code and does not rest that on the lines of the source, so nothing of it was kept." };
  // A diff is of lines that were read. Without them it would be a diff of code the model made up.
  if (answer.patch && (!answer.patch.evidence.includes(SOURCE_ID) || answer.patch.evidence.some((id) => !known.has(id)))) return { ok: false, why: "The answer writes a change to code and does not rest it on the lines of the source, so nothing of it was kept." };
  const kept = (list: AiSentence[]): AiSentence[] => list.map((one) => ({ text: tidy(one.text), evidence: [...new Set(one.evidence)] }));
  // The same severity as the stored one is no suggestion.
  const severity = answer.severity && answer.severity.suggested !== brief.finding.severity ? { suggested: answer.severity.suggested, why: kept(answer.severity.why) } : null;
  const reachability = answer.reachability ? { verdict: answer.reachability.verdict, why: kept(answer.reachability.why) } : null;
  const evidence = [...brief.evidence.map(({ id, tool, ruleId }) => ({ id, tool, ruleId })), ...(brief.source ? [{ id: SOURCE_ID, tool: "source", ruleId: `${brief.source.path} from line ${brief.source.startLine}` }] : [])];
  // The model says that its diff is of the lines it was given. One that is not is left out, and the page says so.
  const fits = answer.patch !== null && brief.source !== undefined && patchFits(answer.patch.diff, brief.source);
  // A diff keeps its spaces and lines. A long dash becomes a hyphen, so that nothing else of it changes.
  const patch = answer.patch && fits ? { diff: maskSensitive(redactSecrets(answer.patch.diff)).replace(/[\u2013\u2014]/g, "-"), evidence: [...new Set(answer.patch.evidence)] } : null;
  return { ok: true, note: { explained: kept(answer.explained), reproduce: kept(answer.reproduce), fix: kept(answer.fix), severity, reachability, check: kept(answer.check), patch, ...(answer.patch && !fits ? { patchLeft: true } : {}), evidence } };
}
