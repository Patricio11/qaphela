import type { CallbackCheck, CallbackResult, PaymentFacts } from "@/scanner-images/egress-proxy/payment-rules";
import { fingerprint } from "./fingerprint";
import type { ObservationDraft, Severity } from "./types";

/**
 * The provider's message (webhook) check, as findings (ROADMAP.md, Phase 6B). Pure: it is handed the facts the
 * proxy came to and turns the weak ones into observations. The facts hold no secret, no signature and no body,
 * so neither does anything here.
 *
 * Five cases were tried, and they fall into three weaknesses. The three cases of a signature that is not
 * verified (none at all, a wrong secret, a changed body) become one finding, because the fix is the same:
 * verify the signature. The old message is a second finding (the timestamp is not checked), and the message
 * taken twice is a third (the handler is not idempotent).
 */

const SIGNATURE: CallbackCheck[] = ["unsigned", "mismatched", "tampered"];
const REFERENCE = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/10-Test_Payment_Functionality";

interface Kind {
  ruleId: string;
  title: string;
  severity: Severity;
  cwe: string;
  why: string;
  fix: string;
}

const SIGNATURE_KIND: Kind = {
  ruleId: "payment-callback:signature",
  title: "A payment provider's message is believed without a verified signature",
  severity: "critical",
  cwe: "CWE-345",
  why: "The message that tells this application a payment arrived is the only thing that marks an order as paid. Anyone who can reach the webhook can forge one and get goods for nothing, because the signature that should prove the provider sent it is not verified.",
  fix: "Verify the signature of every provider's message against the provider's secret before acting on it, and refuse the message when it is missing, does not fit, or was taken over a different body than the one received. Keep the secret out of the code and read it from configuration.",
};
const REPLAY_KIND: Kind = {
  ruleId: "payment-callback:replay",
  title: "A payment provider's message is believed long after it was signed",
  severity: "high",
  cwe: "CWE-294",
  why: "The signature is verified but its timestamp is not, so a message that was captured once can be sent again at any time to mark an order as paid. A captured message does not stop working.",
  fix: "Include the timestamp in what the signature is taken over, and refuse a message whose timestamp is outside a short tolerance window, a few minutes at most.",
};
const IDEMPOTENCY_KIND: Kind = {
  ruleId: "payment-callback:idempotency",
  title: "A payment provider's message is acted on again when it is delivered twice",
  severity: "high",
  cwe: "CWE-799",
  why: "Providers deliver the same message more than once by design, so a handler that acts on each delivery credits a balance, or settles an order, more than once for a single payment.",
  fix: "Record the id of every message that has been handled, and when one arrives whose id has been seen, acknowledge it and do nothing further, in the same transaction that records it.",
};

const draftFor = (kind: Kind, weak: CallbackResult[], at: { origin: string; webhook: string }, category: ObservationDraft["category"]): ObservationDraft => ({
  tool: "payment-callbacks",
  ruleId: kind.ruleId,
  toolSeverity: null,
  fingerprint: fingerprint({ kind: "url", category, ruleFamily: kind.ruleId, url: at.origin + at.webhook, method: "POST" }),
  title: kind.title,
  category,
  cwe: kind.cwe,
  location: { kind: "url", value: at.origin + at.webhook, method: "POST" },
  severity: kind.severity,
  severityReasons: [kind.why],
  confidence: "high",
  verification: "verified",
  description: `${weak.map((one) => one.detail).join(" ")} It was tested against the Qaphela stand-in provider, which took no real payment, with forged messages whose signatures and bodies were not kept.`,
  remediation: kind.fix,
  references: [REFERENCE],
  evidence: { kind: "text", text: [`POST ${at.origin + at.webhook}`, ...weak.map((one) => `- ${one.detail}`)].join("\n") },
});

/** What the provider's message check found, as findings. The `at` is the target's origin and the webhook path of the settings. */
export function callbackDrafts(facts: Pick<PaymentFacts, "callbacks">, at: { origin: string; webhook: string }): ObservationDraft[] {
  const weak = (facts.callbacks ?? []).filter((one) => one.outcome === "weak");
  const drafts: ObservationDraft[] = [];
  const signature = weak.filter((one) => SIGNATURE.includes(one.check));
  if (signature.length > 0) drafts.push(draftFor(SIGNATURE_KIND, signature, at, "auth"));
  const old = weak.filter((one) => one.check === "old");
  if (old.length > 0) drafts.push(draftFor(REPLAY_KIND, old, at, "auth"));
  const twice = weak.filter((one) => one.check === "twice");
  if (twice.length > 0) drafts.push(draftFor(IDEMPOTENCY_KIND, twice, at, "other"));
  return drafts;
}
