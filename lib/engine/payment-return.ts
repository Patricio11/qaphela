import type { PaymentFacts, ReturnResult } from "@/scanner-images/egress-proxy/payment-rules";
import { fingerprint } from "./fingerprint";
import type { ObservationDraft } from "./types";

/**
 * The return page check, as a finding (ROADMAP.md, Phase 6B). Pure: it is handed the facts the proxy came to
 * and turns a weak result into an observation. The facts hold no secret, no signature and no body, so neither
 * does anything here.
 */

const REFERENCE = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/10-Test_Payment_Functionality";

/** What the return page check found, as a finding. `returnPath` is the page the provider sends the payer back to. */
export function returnDrafts(facts: Pick<PaymentFacts, "returns">, at: { origin: string; returnPath: string }): ObservationDraft[] {
  const weak = (facts.returns ?? []).filter((one: ReturnResult) => one.outcome === "weak");
  if (weak.length === 0) return [];
  const url = at.origin + at.returnPath.replace("{order}", "1");
  return [
    {
      tool: "payment-return",
      ruleId: "payment-return:marks-paid",
      toolSeverity: null,
      fingerprint: fingerprint({ kind: "url", category: "other", ruleFamily: "payment-return:marks-paid", url, method: "GET" }),
      title: "An order is marked paid by opening the return page",
      category: "other",
      cwe: "CWE-345",
      location: { kind: "url", value: url, method: "GET" },
      severity: "high",
      severityReasons: ["The page the provider sends the payer back to is trusted as proof of payment, so a buyer who opens the success page of their own pending order has it marked paid without any money moving. The return of a browser is under the payer's control and proves nothing."],
      confidence: "high",
      verification: "verified",
      description: `${weak.map((one) => one.detail).join(" ")} It was tested against the Qaphela stand-in provider, which took no real payment, and the card was never paid.`,
      remediation: "Treat the return page only as a place to show the payer the current state, read from the order itself. Mark an order paid only on a verified provider's message (or a server-to-server check with the provider), never because the payer's browser arrived at a success URL.",
      references: [REFERENCE],
      evidence: { kind: "text", text: [`GET ${url}`, ...weak.map((one) => `- ${one.detail}`)].join("\n") },
    },
  ];
}
