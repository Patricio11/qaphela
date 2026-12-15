/**
 * Authenticator codes (TOTP, RFC 6238), for a test account with two-factor sign-in. The person gives
 * the account's setup key, the same one an authenticator app is given. Same rules as proxy.ts: no
 * dependencies, no syntax that needs compiling.
 */
import { createHmac } from "node:crypto";

export interface OtpSettings {
  key: Buffer;
  digits: number;
  period: number;
  algorithm: "sha1" | "sha256" | "sha512";
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function fromBase32(text: string): Buffer | null {
  const clean = text.replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
  if (clean.length < 8 || !/^[A-Z2-7]+$/.test(clean)) return null;
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;
  for (const letter of clean) {
    value = (value << 5) | BASE32.indexOf(letter);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
      value &= (1 << bits) - 1;
    }
  }
  return Buffer.from(bytes);
}

/** A setup key as an app shows it ("JBSW Y3DP ..."), or the otpauth:// address inside the QR code. Null when it is neither. */
export function readOtpKey(text: string): OtpSettings | null {
  const trimmed = text.trim();
  if (!/^otpauth:/i.test(trimmed)) {
    const key = fromBase32(trimmed);
    return key && { key, digits: 6, period: 30, algorithm: "sha1" };
  }
  if (!URL.canParse(trimmed)) return null;
  const url = new URL(trimmed);
  const key = fromBase32(url.searchParams.get("secret") ?? "");
  const digits = Number(url.searchParams.get("digits") ?? 6);
  const period = Number(url.searchParams.get("period") ?? 30);
  const algorithm = (url.searchParams.get("algorithm") ?? "SHA1").toLowerCase().replace("-", "");
  if (!key || url.host.toLowerCase() !== "totp" || ![6, 7, 8].includes(digits) || !(period >= 10 && period <= 60)) return null;
  if (algorithm !== "sha1" && algorithm !== "sha256" && algorithm !== "sha512") return null;
  return { key, digits, period, algorithm };
}

export const otpStep = (settings: OtpSettings, nowMs: number): number => Math.floor(nowMs / 1000 / settings.period);

/** The code for one time step. */
export function otpCode(settings: OtpSettings, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac(settings.algorithm, settings.key).update(counter).digest();
  const offset = (mac.at(-1) ?? 0) & 0xf;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** settings.digits).padStart(settings.digits, "0");
}
