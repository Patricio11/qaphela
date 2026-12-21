import type { PaymentFacts, RaceResult } from "@/scanner-images/egress-proxy/payment-rules";
import { fingerprint } from "./fingerprint";
import type { ObservationDraft } from "./types";

/**
 * The "twice at once" check, as findings (ROADMAP.md, Phase 6B). Pure: it is handed the facts the proxy came to
 * and turns the weak ones into observations. The facts hold no secret, no signature and no body, so neither
 * does anything here.
 *
 * A weak voucher and a weak refund are two findings, each at its own endpoint, because the endpoint is where the
 * missing lock is. The fix is the same for both.
 */

const REFERENCE = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/10-Test_Payment_Functionality";

const TITLE: Record<RaceResult["check"], string> = {
  voucher: "A voucher can be redeemed more than once by racing requests",
  refund: "An order can be refunded more than once by racing requests",
};
const WHY: Record<RaceResult["check"], string> = {
  voucher: "The voucher is checked as unused and then marked used in two steps with no lock between them, so several requests sent together each pass the check before any marks it used, and each credits the wallet. A voucher worth money can be spent many times over.",
  refund: "The order is checked as refundable and then refunded in two steps with no lock between them, so several requests sent together each pass the check before any records the refund, and each credits the wallet. One payment can be refunded many times over.",
};
const FIX: Record<RaceResult["check"], string> = {
  voucher: "Mark the voucher used and credit the wallet in one atomic step, under a lock or a conditional update that only one request can win (for example an UPDATE that sets used = true WHERE used = false, and acts only when it changed a row).",
  refund: "Record the refund and credit the wallet in one atomic step, under a lock or a conditional update that only one request can win, so a second refund of the same order changes nothing.",
};

const pathOf = (check: RaceResult["check"], config: { refundPath?: string; voucher?: { redeem: { path: string } } }): string | undefined =>
  check === "voucher" ? config.voucher?.redeem.path : config.refundPath;

/** What the "twice at once" check found, as findings. `config` supplies the endpoint each case raced. */
export function raceDrafts(facts: Pick<PaymentFacts, "races">, at: { origin: string; refundPath?: string; voucher?: { redeem: { path: string } } }): ObservationDraft[] {
  const drafts: ObservationDraft[] = [];
  for (const one of (facts.races ?? []).filter((race: RaceResult) => race.outcome === "weak")) {
    const path = pathOf(one.check, at);
    if (path === undefined) continue;
    const url = at.origin + path.replace("{order}", "1");
    drafts.push({
      tool: "payment-race",
      ruleId: `payment-race:${one.check}`,
      toolSeverity: null,
      fingerprint: fingerprint({ kind: "url", category: "other", ruleFamily: `payment-race:${one.check}`, url, method: "POST" }),
      title: TITLE[one.check],
      category: "other",
      cwe: "CWE-362",
      location: { kind: "url", value: url, method: "POST" },
      severity: "high",
      severityReasons: [WHY[one.check]],
      confidence: "high",
      verification: "verified",
      description: `${one.detail} It was tested against the Qaphela stand-in provider, which took no real payment, with a handful of requests sent together, never a flood.`,
      remediation: FIX[one.check],
      references: [REFERENCE],
      evidence: { kind: "text", text: [`POST ${url}`, `- ${one.detail}`].join("\n") },
    });
  }
  return drafts;
}
