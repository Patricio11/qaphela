"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useState, useTransition } from "react";
import { confirmPaymentAction, removePaymentAction } from "@/app/(app)/targets/[id]/writes/actions";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, type SelectOption } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/components/ui/toast";
import { PAYMENT_CONFIRMATION, type PaymentInput } from "@/lib/writes/payment-input";
import { SECRET_MIN } from "@/scanner-images/egress-proxy/payment-rules";

const TYPES = [
  { value: "json", label: "JSON" },
  { value: "form", label: "Form" },
];
/** The published test numbers that pay. No other number can be chosen, and the server takes no other. */
const CARDS = [
  { value: "4242424242424242", label: "4242 4242 4242 4242 (test card, pays)" },
  { value: "5555555555554444", label: "5555 5555 5555 4444 (test card, pays)" },
];
const NOBODY = "none";

/**
 * The settings of the payment checks. The two secrets of the stand-in are kept in this dialog only while it is
 * open: they are sent once, never come back from the server, and are never filled in from what is saved.
 * `saved`: there are secrets saved for this target, so the two fields may stay empty.
 */
export function PaymentDialog({ targetId, initial, identities, saved, trigger }: { targetId: string; initial: PaymentInput; identities: SelectOption[]; saved: boolean; trigger: ReactNode }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const [input, setInput] = useState(initial);
  const [secrets, setSecrets] = useState({ webhookSecret: "", controlToken: "" });
  // Never pre-ticked: whatever was changed has to be confirmed again.
  const [confirmed, setConfirmed] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [problem, setProblem] = useState<string>();
  const set = (name: keyof PaymentInput) => (value: string) => {
    setInput((before) => ({ ...before, [name]: value }));
    setConfirmed(false);
    setProblem(undefined);
  };
  const field = (name: keyof PaymentInput) => ({ name, value: input[name], onChange: (event: { target: { value: string } }) => set(name)(event.target.value), error: errors[name], autoComplete: "off" });
  const secret = (name: keyof typeof secrets) => ({
    name,
    type: "password",
    value: secrets[name],
    onChange: (event: { target: { value: string } }) => {
      setSecrets((before) => ({ ...before, [name]: event.target.value }));
      setConfirmed(false);
    },
    error: errors[name],
    // Not a password of this site: a password manager should neither offer one nor keep this.
    autoComplete: "new-password",
    placeholder: saved ? "Saved. Leave both empty to keep them." : "",
  });
  const close = (next: boolean) => {
    setOpen(next);
    if (!next) setSecrets({ webhookSecret: "", controlToken: "" });
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    startTransition(async () => {
      const result = await confirmPaymentAction(targetId, input, secrets, confirmed);
      if (result.ok) {
        setErrors({});
        setProblem(undefined);
        close(false);
        toast({ title: "Payment checks confirmed." });
        router.refresh();
      } else {
        setErrors(result.fieldErrors ?? {});
        setProblem(result.fieldErrors ? undefined : result.error);
      }
    });
  };
  const others = [{ value: NOBODY, label: "Nobody: do not try it" }, ...identities.filter((one) => one.value !== input.ownerId)];
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent title="Payment checks" description="{order} in a path stands for the order that Qaphela makes. No real card is used: the provider is the Qaphela stand-in, on the network of the target.">
        <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
          <Input label="Stand-in provider" mono {...field("provider")} placeholder="http://provider:8080" hint="As the target reaches it: http://, the name of its container or its Compose service, and a port. An address, a name with a dot or this computer is not taken, because it could be a real provider." />
          <Input label="Secret for the messages" mono {...secret("webhookSecret")} hint={`What the stand-in was started with as STANDIN_WEBHOOK_SECRET, at least ${SECRET_MIN} characters. It is encrypted, and never shown again.`} />
          <Input label="Token for the record" mono {...secret("controlToken")} hint="What the stand-in was started with as STANDIN_CONTROL_TOKEN. The application under test must not know it." />
          <Select label="Test card for the honest payment" options={CARDS} value={input.card.replace(/[\s-]/g, "")} onValueChange={set("card")} error={errors.card} />
          <Select label="Buys as" options={identities} value={input.ownerId} onValueChange={set("ownerId")} error={errors.ownerId} />
          <Select label="Tries the buyer's order as" options={others} value={input.otherId === "" ? NOBODY : input.otherId} onValueChange={(value) => set("otherId")(value === NOBODY ? "" : value)} error={errors.otherId} />
          <Input label="Currency" mono {...field("currency")} placeholder="ZAR" hint="Three capital letters: what the shop charges in." />
          <Input label="Make an order: POST to" mono {...field("orderPath")} placeholder="/api/orders" />
          <Select label="Make an order: sent as" options={TYPES} value={input.orderType} onValueChange={set("orderType")} />
          <Textarea label="Make an order: fields" mono rows={3} {...field("orderFields")} hint="What an honest buyer sends, without an amount. Never a card number." />
          <Input label="Make an order: the answer names the order in" mono {...field("orderIdField")} />
          <Input label="Amount field (optional)" mono {...field("amountField")} hint="A field that a changed request could add to the order to say what it costs. Empty: not tried." />
          <Input label="Currency field (optional)" mono {...field("currencyField")} />
          <Input label="Ask to pay: POST to" mono {...field("payPath")} placeholder="/api/orders/{order}/pay" />
          <Input label="Ask to pay: the answer holds the provider's page in" mono {...field("payUrlField")} />
          <Input label="Read the order: GET" mono {...field("readPath")} placeholder="/api/orders/{order}" />
          <Input label="Read the order: its status is in" mono {...field("statusField")} />
          <Input label="Read the order: the status once it is paid for" mono {...field("paidValue")} />
          <Input label="The provider's messages arrive at" mono {...field("webhookPath")} placeholder="/webhooks/provider" />
          <Input label="Return page (optional)" mono {...field("returnPath")} placeholder="/orders/{order}/return" hint="Where the provider sends the payer back. Empty: not tried." />
          <Input label="Balance: GET (optional)" mono {...field("walletPath")} hint="Needed to judge a voucher or a refund." />
          {input.walletPath.trim() !== "" ? <Input label="Balance: its field" mono {...field("walletField")} /> : null}
          <Input label="Make a top-up order: POST to (optional)" mono {...field("topupPath")} placeholder="/api/orders" hint="An order that pays into the balance when it settles. The same provider's message is then delivered twice, and the balance is read to see whether the second one was taken a second time. Needs the balance above. Empty: not checked." />
          {input.topupPath.trim() !== "" ? (
            <>
              <Select label="Make a top-up order: sent as" options={TYPES} value={input.topupType} onValueChange={set("topupType")} />
              <Textarea label="Make a top-up order: fields" mono rows={3} {...field("topupFields")} hint="What an honest buyer sends for a top-up, without an amount. Never a card number." />
              <Input label="Make a top-up order: the answer names the order in" mono {...field("topupIdField")} />
            </>
          ) : null}
          <Input label="Ask for a voucher: POST to (optional)" mono {...field("voucherIssuePath")} hint="How a fresh voucher is had on this test system. Empty: not tried." />
          {input.voucherIssuePath.trim() !== "" || input.voucherRedeemPath.trim() !== "" ? (
            <>
              <Input label="Ask for a voucher: the answer holds its code in" mono {...field("voucherCodeField")} />
              <Input label="Use a voucher: POST to" mono {...field("voucherRedeemPath")} />
              <Select label="Use a voucher: sent as" options={TYPES} value={input.voucherRedeemType} onValueChange={set("voucherRedeemType")} />
              <Textarea label="Use a voucher: fields" mono rows={3} {...field("voucherRedeemFields")} hint="One field has to be {code}." />
            </>
          ) : null}
          <Input label="Refund an order: POST to (optional)" mono {...field("refundPath")} placeholder="/api/orders/{order}/refund" />
          <Input label="Cancel an order: POST to (optional)" mono {...field("cancelPath")} placeholder="/api/orders/{order}/cancel" />
          <div className="flex flex-col gap-3 rounded-panel border border-sev-medium bg-sev-medium-soft px-4 py-3">
            <p className="text-ink">
              These checks run only where Qaphela has checked that the target and the stand-in are containers on a network without a route out. A setting of the application called sandbox or test mode is not asked for, and would prove nothing. Each scan asks for your approval again.
            </p>
            <Checkbox label={PAYMENT_CONFIRMATION} checked={confirmed} onCheckedChange={setConfirmed} error={errors.confirmed} />
          </div>
          {problem ? (
            <p role="alert" className="break-words text-sev-high">
              {problem}
            </p>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button onClick={() => close(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={pending}>
              Confirm payment checks
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function RemovePaymentButton({ targetId }: { targetId: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  return (
    <Button
      size="sm"
      variant="ghost"
      disabled={pending}
      aria-label="Remove payment checks"
      onClick={() =>
        startTransition(async () => {
          const result = await removePaymentAction(targetId);
          if (result.ok) {
            toast({ title: "Payment checks removed." });
            router.refresh();
          } else toast({ title: "Payment checks were not removed.", detail: result.error, tone: "error" });
        })
      }
    >
      Remove
    </Button>
  );
}
