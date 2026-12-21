import type http from "node:http";
export const PAY_USERS: Record<"alice" | "bob", { password: string }>;
export const PAY_WEAK: string[];
export const PRICES: { basic: number; topup: number };
export const CURRENCY: string;
export const VOUCHER_WORTH: number;
export interface PayOrder {
  id: string;
  owner: string;
  sku: string;
  owed: number;
  charge: number;
  currency: string;
  status: "pending" | "paid" | "cancelled" | "refunded";
  payment: string | null;
  paid: number;
}
export function createPayApp(
  port: number,
  options: { fixed?: boolean; weak?: string[]; publicUrl?: string; delay?: number; now?: () => number; provider: { url: string; key: string; secret: string } },
): http.Server & { planted: { paidWithoutPayment: string[]; believed: string[]; creditedTooMuch: number; strangers: string[] }; orders: Map<string, PayOrder>; wallets: Record<string, number> };
