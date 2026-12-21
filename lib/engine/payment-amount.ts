import type { AmountCheck, AmountResult, PaymentFacts } from "@/scanner-images/egress-proxy/payment-rules";
import { fingerprint } from "./fingerprint";
import type { ObservationDraft, Severity } from "./types";

/**
 * The amount check, as findings (ROADMAP.md, Phase 6B). Pure: it is handed the facts the proxy came to and
 * turns the weak ones into observations. The facts hold no secret, no signature and no body, so neither does
 * anything here.
 *
 * Four cases were tried, and they fall into two weaknesses. The three cases where the request decides the price
 * (its own amount, its own currency, or an amount of zero or less that pays for nothing) become one finding, in
 * the order request, because the fix is the same: the server, not the request, decides the price. The message
 * whose amount is not compared with what was owed is a second finding, in the webhook handler.
 */

const CLIENT: AmountCheck[] = ["client-amount", "client-currency", "free-order"];
const REFERENCE = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/10-Test_Payment_Functionality";

interface Kind {
  ruleId: string;
  title: string;
  severity: Severity;
  cwe: string;
  why: string;
  fix: string;
}

const CLIENT_KIND: Kind = {
  ruleId: "payment-amount:client",
  title: "The price of an order is taken from the buyer's own request",
  severity: "critical",
  cwe: "CWE-472",
  why: "The amount or the currency the provider is asked to charge comes from the request the buyer's browser sends, so a buyer can set their own price, pay in another currency, or send nothing to pay and still have the order treated as paid.",
  fix: "Decide the amount and the currency on the server from the product or the order, never from the request. Ignore any amount or currency a client sends, and refuse an order that tries to set one.",
};
const UNCHECKED_KIND: Kind = {
  ruleId: "payment-amount:unchecked",
  title: "What a payment settles is not compared with what the order owed",
  severity: "high",
  cwe: "CWE-840",
  why: "When the provider reports that a payment arrived, the amount and currency it reports are not checked against what the order owed, so a message naming any amount, even a tiny one, marks the order as fully paid.",
  fix: "On every settlement, compare the amount and the currency the provider reports with what the order owed, and refuse to mark the order paid when they do not match.",
};

const draftFor = (kind: Kind, weak: AmountResult[], url: string): ObservationDraft => ({
  tool: "payment-amount",
  ruleId: kind.ruleId,
  toolSeverity: null,
  fingerprint: fingerprint({ kind: "url", category: "other", ruleFamily: kind.ruleId, url, method: "POST" }),
  title: kind.title,
  category: "other",
  cwe: kind.cwe,
  location: { kind: "url", value: url, method: "POST" },
  severity: kind.severity,
  severityReasons: [kind.why],
  confidence: "high",
  verification: "verified",
  description: `${weak.map((one) => one.detail).join(" ")} It was tested against the Qaphela stand-in provider, which took no real payment, and the card was never paid.`,
  remediation: kind.fix,
  references: [REFERENCE],
  evidence: { kind: "text", text: [`POST ${url}`, ...weak.map((one) => `- ${one.detail}`)].join("\n") },
});

/** What the amount check found, as findings. `orderPath` is where an order is made, `webhook` where its messages arrive. */
export function amountDrafts(facts: Pick<PaymentFacts, "amounts">, at: { origin: string; orderPath: string; webhook: string }): ObservationDraft[] {
  const weak = (facts.amounts ?? []).filter((one) => one.outcome === "weak");
  const drafts: ObservationDraft[] = [];
  const client = weak.filter((one) => CLIENT.includes(one.check));
  if (client.length > 0) drafts.push(draftFor(CLIENT_KIND, client, at.origin + at.orderPath));
  const unchecked = weak.filter((one) => one.check === "unchecked");
  if (unchecked.length > 0) drafts.push(draftFor(UNCHECKED_KIND, unchecked, at.origin + at.webhook));
  return drafts;
}
