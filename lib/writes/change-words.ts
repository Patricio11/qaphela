import type { changeAttempts, ChangeState, CleanupState } from "@/db/schema";

/** How an entry of the ledger of changes is put into words, and what a person has to do about it. Pure. */

export type Change = typeof changeAttempts.$inferSelect;
type Standing = Pick<Change, "kind" | "state" | "cleanup">;

export const CHANGE_WORD: Record<ChangeState, string> = {
  attempted: "Attempted",
  not_sent: "Not sent",
  response_received: "Response received",
  effect_verified: "Effect verified",
  no_effect_verified: "No effect verified",
  unresolved: "Unresolved",
};

/**
 * The changes that Qaphela means to make, each on something it knows, the requests of the payment checks, and the requests of a nuclei template that a
 * person approved, because its review says what it leaves or changes. A lost one has to be settled. What a
 * scanner makes up and a sign-in are kept in the same ledger and are unresolved in the same way, but nobody
 * can say where to look, and losing one is usual on Deep. So those are listed, and stop nothing.
 */
export const SETTLED_BY_PERSON: Change["kind"][] = ["write", "recovery", "payment", "template"];

/** Nobody knows what came of it, and nobody has settled it. This is what stops the next change on the target. */
export const isUnsettled = ({ kind, state, cleanup }: Standing): boolean => SETTLED_BY_PERSON.includes(kind) && (state === "unresolved" || state === "attempted") && cleanup !== "removed" && cleanup !== "reported";

/** A person has to look. Also for something that is known to be there and that Qaphela could not remove. */
export const needsPerson = (change: Standing): boolean => (change.state === "unresolved" && isUnsettled(change)) || change.cleanup === "manual";

/** What a person reports is in the words of a report, and never in those of a check. */
export function cleanupWord({ cleanup, reportedBy, op }: Pick<Change, "cleanup" | "reportedBy" | "op">): string {
  const words: Record<CleanupState, string> = {
    none: "",
    pending: "Pending",
    removed: "Removal checked",
    manual: "Needs a person",
    reported: `${op === "create" ? "Removed" : "Settled"} according to ${reportedBy ?? "a person"}`,
  };
  return words[cleanup];
}

const OP_WORD: Record<Change["op"], string> = { create: "Create a test record", update: "Change a test record", delete: "Delete a test record", read: "Read a test record by POST", "reset-request": "Ask for a password reset", reset: "Set a new password", "sign-in": "Sign in", "sign-out": "Sign out", probe: "Request of a scanner", order: "Make a test order", "ask-to-pay": "Ask to pay for a test order", pay: "Pay at the stand-in provider with a test card", webhook: "Send a forged provider's message", refund: "Ask to refund a test order", cancel: "Ask to cancel a test order", voucher: "Ask for a test voucher, or use one", return: "Open the return page of a test order" };
export const opWord = (change: Pick<Change, "op"> & Partial<Pick<Change, "template">>): string => (change.template ? `Request of the nuclei template ${change.template.id}` : OP_WORD[change.op]);

export const fullStop = (text: string) => (/[.!?]$/.test(text) ? text : `${text}.`);

/** Where to look, what to remove and how to check it. Null when nobody has to do anything. */
export function whatToDo(change: Change): string | null {
  if (!needsPerson(change)) return null;
  if (change.kind === "recovery") {
    const about = { "reset-request": "A message with a reset link may be in the test mailbox, and a token may wait to be used.", reset: "The password of the throwaway account may be another one now.", "sign-in": "A session of the throwaway account may be open." } as Partial<Record<Change["op"], string>>;
    return `${about[change.op] ?? "The throwaway account may have changed."} Only the throwaway account is concerned. Check that the application works for it, or make a new one, and then say so here.`;
  }
  if (change.kind === "payment") {
    const about = { order: "A test order may have been made.", "ask-to-pay": "A payment for a test order may have been started at the stand-in provider.", pay: "A payment may have been made at the stand-in provider, with a test card. No real card was used, and no real money moved.", webhook: "A forged provider's message was sent to the target, to test how it checks one. No real card was used, and no real money moved.", refund: "A test order may have been refunded into the wallet of a test account.", cancel: "A test order may have been cancelled.", voucher: "A test voucher may have been made or used.", return: "The return page of a test order was opened, which may have marked it as paid." } as Partial<Record<Change["op"], string>>;
    return `${about[change.op] ?? "A test order may have changed."} Look at the orders of the buyer on the target and at the record of the stand-in. Qaphela does not remove them. When you know what is there, say so here.`;
  }
  if (change.template?.class === "state-modifying")
    return `Look at what this template changes or deletes: ${fullStop(change.template.leaves)} If it was changed or is gone, put back what was there, and then look again that it is right. Qaphela does not revert it automatically.`;
  if (change.template) return `Look for what this template leaves: ${fullStop(change.template.leaves)} If it is there, remove it, and then look again that it is gone. Qaphela does not remove it.`;
  const where = change.artefact ? `Open ${change.artefact}.` : change.marker ? `Search the application and its database for ${change.marker}.` : `Look at what ${change.method} ${change.url} changes.`;
  if (change.op === "create") return `${where} If the record is there, delete it, and then look again that it is gone.`;
  return `${where} It is about a record that a scan made. If the record is still there, delete it, and then look again that it is gone.`;
}

export const unsettledReason = (count: number): string => `${count === 1 ? "An earlier change" : `${count} earlier changes`} on this target ${count === 1 ? "is" : "are"} unresolved. Settle ${count === 1 ? "it" : "them"} under "Changes to the target" first. The rest of the scan goes on.`;
