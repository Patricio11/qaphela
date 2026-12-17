import type http from "node:http";

export const OTP_KEY: string;
export const ALICE_PASSWORD: string;
export const INES_PASSWORD: string;
export const ALICE_PAPER: string;

export function createSignInApp(
  port: number,
  providerPort: number,
  options?: { weak?: string[]; now?: () => number },
): {
  app: http.Server;
  provider: http.Server;
  planted: { deleted: number; codesUsed: number; codesRefused: number; bobArrived: number; requests: number; sessions: Map<string, string>; provider: string };
};
