import type { PaymentFacts, WhoseResult } from "@/scanner-images/egress-proxy/payment-rules";
import { fingerprint } from "./fingerprint";
import type { ObservationDraft } from "./types";

/**
 * The "whose payment" check, as findings (ROADMAP.md, Phase 6B). Pure: it is handed the facts the proxy came to
 * and turns the weak ones into observations. The facts hold no secret and no body, so neither does anything here.
 *
 * Each weak case is its own finding at its own endpoint, because the endpoint is where the ownership check is
 * missing. Reading another's order is a disclosure; cancelling or refunding one is a change made in another's
 * name, and the refund moves money into the stranger's wallet, so it is the gravest of the three.
 */

const REFERENCE = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References";

const TITLE: Record<WhoseResult["check"], string> = {
  "other-read": "One account can read another's order",
  "other-cancel": "One account can cancel another's order",
  "other-refund": "One account can refund another's order into its own wallet",
};
const WHY: Record<WhoseResult["check"], string> = {
  "other-read": "The order is shown to whoever is signed in, not only to the account that owns it, so anyone can read another customer's order by its id, with its amount and its status.",
  "other-cancel": "The order is cancelled for whoever is signed in, not only for the account that owns it, so anyone can cancel another customer's order by its id.",
  "other-refund": "The order is refunded for whoever asks, not only for the account that owns it, and the refund is credited to the account that asked, so anyone can refund another customer's paid order and take the money into their own wallet.",
};
const FIX: Record<WhoseResult["check"], string> = {
  "other-read": "On every order endpoint, check that the order belongs to the signed-in account before anything is returned, and answer as though the order did not exist when it does not belong to them.",
  "other-cancel": "On every order endpoint, check that the order belongs to the signed-in account before it is changed, and answer as though the order did not exist when it does not belong to them.",
  "other-refund": "On every order endpoint, check that the order belongs to the signed-in account before it is changed, and credit a refund only to the account that owns the order, never to whoever asked for it.",
};
const SEVERITY: Record<WhoseResult["check"], ObservationDraft["severity"]> = {
  "other-read": "high",
  "other-cancel": "high",
  "other-refund": "critical",
};
const METHOD: Record<WhoseResult["check"], "GET" | "POST"> = {
  "other-read": "GET",
  "other-cancel": "POST",
  "other-refund": "POST",
};

const pathOf = (check: WhoseResult["check"], at: { readPath: string; cancelPath?: string; refundPath?: string }): string | undefined =>
  check === "other-read" ? at.readPath : check === "other-cancel" ? at.cancelPath : at.refundPath;

/** What the "whose payment" check found, as findings. `at` supplies the endpoint each case reached. */
export function whoseDrafts(facts: Pick<PaymentFacts, "whose">, at: { origin: string; readPath: string; cancelPath?: string; refundPath?: string }): ObservationDraft[] {
  const drafts: ObservationDraft[] = [];
  for (const one of (facts.whose ?? []).filter((whose: WhoseResult) => whose.outcome === "weak")) {
    const path = pathOf(one.check, at);
    if (path === undefined) continue;
    const method = METHOD[one.check];
    const url = at.origin + path.replace("{order}", "1");
    drafts.push({
      tool: "payment-whose",
      ruleId: `payment-whose:${one.check}`,
      toolSeverity: null,
      fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: `payment-whose:${one.check}`, url, method }),
      title: TITLE[one.check],
      category: "access_control",
      cwe: "CWE-639",
      location: { kind: "url", value: url, method },
      severity: SEVERITY[one.check],
      severityReasons: [WHY[one.check]],
      confidence: "high",
      verification: "verified",
      description: `${one.detail} It was tested with a second signed-in identity asking for the buyer's own order, and judged by what the buyer then read back of that order.`,
      remediation: FIX[one.check],
      references: [REFERENCE],
      evidence: { kind: "text", text: [`${method} ${url}`, `- ${one.detail}`].join("\n") },
    });
  }
  return drafts;
}
