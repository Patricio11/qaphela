import type { FieldValue } from "@/scanner-images/egress-proxy/recipes";
import { cardDigits, type PaymentFlowConfig, type PaymentSend } from "@/scanner-images/egress-proxy/payment-rules";
import { fieldsOf } from "./input";

/**
 * The settings of the payment checks as their dialog holds them, and back. Pure and free of Node: the browser
 * uses it too. The two secrets of the stand-in are no part of it: they are entered apart, sent once, and never
 * come back to a form.
 */

export interface PaymentInput {
  provider: string;
  card: string;
  ownerId: string;
  /** Empty: none. */
  otherId: string;
  currency: string;
  orderPath: string;
  orderType: string;
  orderFields: string;
  orderIdField: string;
  /** Empty: not tried. */
  amountField: string;
  currencyField: string;
  payPath: string;
  payUrlField: string;
  readPath: string;
  statusField: string;
  paidValue: string;
  webhookPath: string;
  /** Each of the rest: empty for "not tried". */
  returnPath: string;
  walletPath: string;
  walletField: string;
  /** A top-up order that credits the wallet. Empty path: the same message twice is not checked. Needs the wallet. */
  topupPath: string;
  topupType: string;
  topupFields: string;
  topupIdField: string;
  voucherIssuePath: string;
  voucherCodeField: string;
  voucherRedeemPath: string;
  voucherRedeemType: string;
  voucherRedeemFields: string;
  refundPath: string;
  cancelPath: string;
}

export const PAYMENT_CONFIRMATION =
  "The provider this application talks to is the Qaphela stand-in and no real provider, the accounts and orders exist only for this test, and no real money can move.";

export const EMPTY_PAYMENT: PaymentInput = {
  provider: "",
  card: "4242 4242 4242 4242",
  ownerId: "",
  otherId: "",
  currency: "",
  orderPath: "",
  orderType: "json",
  orderFields: "{\n}",
  orderIdField: "id",
  amountField: "",
  currencyField: "",
  payPath: "",
  payUrlField: "pay_url",
  readPath: "",
  statusField: "status",
  paidValue: "paid",
  webhookPath: "",
  returnPath: "",
  walletPath: "",
  walletField: "balance",
  topupPath: "",
  topupType: "json",
  topupFields: '{\n  "sku": "topup"\n}',
  topupIdField: "id",
  voucherIssuePath: "",
  voucherCodeField: "code",
  voucherRedeemPath: "",
  voucherRedeemType: "json",
  voucherRedeemFields: '{\n  "code": "{code}"\n}',
  refundPath: "",
  cancelPath: "",
};

export function paymentInputOf(config: PaymentFlowConfig): PaymentInput {
  const { order, pay, read, wallet, topup, voucher } = config;
  return {
    ...EMPTY_PAYMENT,
    provider: config.provider,
    card: config.card,
    ownerId: config.owner,
    otherId: config.other ?? "",
    currency: config.currency,
    orderPath: order.path,
    orderType: order.type,
    orderFields: JSON.stringify(order.fields, null, 2),
    orderIdField: order.idField,
    amountField: config.amountField ?? "",
    currencyField: config.currencyField ?? "",
    payPath: pay.path,
    payUrlField: pay.urlField,
    readPath: read.path,
    statusField: read.statusField,
    paidValue: read.paid,
    webhookPath: config.webhook,
    returnPath: config.returnPath ?? "",
    ...(wallet ? { walletPath: wallet.path, walletField: wallet.field } : {}),
    ...(topup ? { topupPath: topup.path, topupType: topup.type, topupFields: JSON.stringify(topup.fields, null, 2), topupIdField: topup.idField } : {}),
    ...(voucher ? { voucherIssuePath: voucher.issuePath, voucherCodeField: voucher.codeField, voucherRedeemPath: voucher.redeem.path, voucherRedeemType: voucher.redeem.type, voucherRedeemFields: JSON.stringify(voucher.redeem.fields, null, 2) } : {}),
    refundPath: config.refundPath ?? "",
    cancelPath: config.cancelPath ?? "",
  };
}

/** What a person wrote. Whether it is allowed is for `paymentProblemOn`. */
export function paymentOf(input: PaymentInput): { ok: true; config: PaymentFlowConfig } | { ok: false; fieldErrors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const send = (path: string, type: string, text: string, name: string): PaymentSend => {
    const fields = fieldsOf(text);
    if (!fields) errors[name] = 'Enter one JSON object, for example {"sku": "basic"}.';
    // `paymentProblem` refuses a list or an object.
    return { path: path.trim(), type: type === "form" ? "form" : "json", fields: (fields ?? {}) as Record<string, FieldValue> };
  };
  const set = (text: string) => text.trim() !== "";
  const order = send(input.orderPath, input.orderType, input.orderFields, "orderFields");
  const topup = set(input.topupPath) ? send(input.topupPath, input.topupType, input.topupFields, "topupFields") : null;
  const redeem = set(input.voucherIssuePath) || set(input.voucherRedeemPath) ? send(input.voucherRedeemPath, input.voucherRedeemType, input.voucherRedeemFields, "voucherRedeemFields") : null;
  if (Object.keys(errors).length > 0) return { ok: false, fieldErrors: errors };
  return {
    ok: true,
    config: {
      provider: input.provider.trim().replace(/\/$/, ""),
      card: cardDigits(input.card.trim()),
      owner: input.ownerId,
      ...(set(input.otherId) ? { other: input.otherId } : {}),
      currency: input.currency.trim(),
      order: { ...order, idField: input.orderIdField.trim() },
      ...(set(input.amountField) ? { amountField: input.amountField.trim() } : {}),
      ...(set(input.currencyField) ? { currencyField: input.currencyField.trim() } : {}),
      pay: { path: input.payPath.trim(), urlField: input.payUrlField.trim() },
      read: { path: input.readPath.trim(), statusField: input.statusField.trim(), paid: input.paidValue.trim() },
      webhook: input.webhookPath.trim(),
      ...(set(input.returnPath) ? { returnPath: input.returnPath.trim() } : {}),
      ...(set(input.walletPath) ? { wallet: { path: input.walletPath.trim(), field: input.walletField.trim() } } : {}),
      ...(topup ? { topup: { ...topup, idField: input.topupIdField.trim() } } : {}),
      ...(redeem ? { voucher: { issuePath: input.voucherIssuePath.trim(), codeField: input.voucherCodeField.trim(), redeem } } : {}),
      ...(set(input.refundPath) ? { refundPath: input.refundPath.trim() } : {}),
      ...(set(input.cancelPath) ? { cancelPath: input.cancelPath.trim() } : {}),
    },
  };
}
