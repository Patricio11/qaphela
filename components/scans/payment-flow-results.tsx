import { Panel, PanelHeader } from "@/components/ui/panel";
import { PAYMENT_REMAINING, paymentCallbackWords, paymentFlowWords } from "@/lib/scan/payment-flow-sentences";
import type { PaymentFacts } from "@/scanner-images/egress-proxy/payment-rules";

/** The honest payment of a scan, both halves of its proof, and the provider's message check. */
export function PaymentFlowResults({ facts, provider }: { facts: PaymentFacts; provider: string | null }) {
  const words = paymentFlowWords(facts);
  const callbacks = paymentCallbackWords(facts);
  return (
    <Panel aria-label="Payment checks">
      <PanelHeader
        title="Payment checks"
        note={`An honest payment, made first, at the stand-in provider${provider ? ` ${provider}` : ""} with a published test card. No real card was used and no real money moved.`}
      />
      <div className="space-y-2 px-5 py-3">
        <p className="font-medium text-ink">{words.outcome}</p>
        {words.proof.length > 0 ? (
          <ul aria-label="The proof" className="list-disc space-y-1 pl-5 text-ink-2">
            {words.proof.map((one) => (
              <li key={one}>{one}</li>
            ))}
          </ul>
        ) : null}
        {facts.notes.length > 0 ? (
          <ul aria-label="Why" className="list-disc space-y-1 pl-5 text-ink-2">
            {facts.notes.map((note) => (
              <li key={note} className="break-words">
                {note}
              </li>
            ))}
          </ul>
        ) : null}
        <p className="text-ink-2">{words.record}</p>
        {facts.callbacks?.length ? (
          <div className="space-y-1 border-t border-rule pt-2">
            <p className="font-medium text-ink">{callbacks.summary}</p>
            <ul aria-label="The provider's message check" className="list-disc space-y-1 pl-5 text-ink-2">
              {callbacks.lines.map((line) => (
                <li key={line} className="break-words">
                  {line}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        <p className="text-[13px] text-ink-3">{PAYMENT_REMAINING}</p>
      </div>
    </Panel>
  );
}
