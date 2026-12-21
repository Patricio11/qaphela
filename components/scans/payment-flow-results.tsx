import { Panel, PanelHeader } from "@/components/ui/panel";
import { PAYMENT_REMAINING, paymentAmountWords, paymentCallbackWords, paymentFlowWords, paymentRaceWords, paymentReturnWords, paymentWhoseWords } from "@/lib/scan/payment-flow-sentences";
import type { PaymentFacts } from "@/scanner-images/egress-proxy/payment-rules";

/** The honest payment of a scan, both halves of its proof, and the weakness checks that follow it. */
export function PaymentFlowResults({ facts, provider }: { facts: PaymentFacts; provider: string | null }) {
  const words = paymentFlowWords(facts);
  const callbacks = paymentCallbackWords(facts);
  const amounts = paymentAmountWords(facts);
  const returns = paymentReturnWords(facts);
  const races = paymentRaceWords(facts);
  const whose = paymentWhoseWords(facts);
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
        {facts.amounts?.length ? (
          <div className="space-y-1 border-t border-rule pt-2">
            <p className="font-medium text-ink">{amounts.summary}</p>
            <ul aria-label="The amount check" className="list-disc space-y-1 pl-5 text-ink-2">
              {amounts.lines.map((line) => (
                <li key={line} className="break-words">
                  {line}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {facts.returns?.length ? (
          <div className="space-y-1 border-t border-rule pt-2">
            <p className="font-medium text-ink">{returns.summary}</p>
            <ul aria-label="The return page check" className="list-disc space-y-1 pl-5 text-ink-2">
              {returns.lines.map((line) => (
                <li key={line} className="break-words">
                  {line}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {facts.races?.length ? (
          <div className="space-y-1 border-t border-rule pt-2">
            <p className="font-medium text-ink">{races.summary}</p>
            <ul aria-label="The twice at once check" className="list-disc space-y-1 pl-5 text-ink-2">
              {races.lines.map((line) => (
                <li key={line} className="break-words">
                  {line}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {facts.whose?.length ? (
          <div className="space-y-1 border-t border-rule pt-2">
            <p className="font-medium text-ink">{whose.summary}</p>
            <ul aria-label="The whose payment check" className="list-disc space-y-1 pl-5 text-ink-2">
              {whose.lines.map((line) => (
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
