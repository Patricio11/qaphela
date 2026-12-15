import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

/**
 * The credential vault (Rule 9). AES-256-GCM with a key that is in the environment and never in the
 * database, so a copy of the database alone gives up nothing.
 *
 * Every credential is bound to its context: the identity it belongs to and the origin it was saved
 * for. Copied to another row, or left behind when the origin changes, it no longer decrypts.
 */

const VERSION = "v1";

export class VaultError extends Error {}

export const NO_KEY = "Blocked: QAPHELA_SECRET_KEY is not set, so a credential cannot be stored safely. Add it to .env as .env.example shows, then restart the dashboard and the worker.";

function keyFrom(value: string | undefined): Buffer {
  if (!value) throw new VaultError(NO_KEY);
  const key = Buffer.from(value, "base64");
  if (key.length !== 32) throw new VaultError("Blocked: QAPHELA_SECRET_KEY must be 32 bytes in base64. .env.example shows how to make one.");
  return key;
}

export function vaultReady(value: string | undefined = process.env.QAPHELA_SECRET_KEY): boolean {
  try {
    keyFrom(value);
    return true;
  } catch {
    return false;
  }
}

/** What a credential is bound to. */
export const identityContext = (identityId: string, origin: string) => `${identityId}|${origin}`;

/** The setup key of the same identity. Its own context, so the two cannot be swapped. */
export const otpContext = (identityId: string, origin: string) => `${identityContext(identityId, origin)}|otp`;

export function encryptSecret(plain: string, context: string, key: string | undefined = process.env.QAPHELA_SECRET_KEY): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", keyFrom(key), iv);
  cipher.setAAD(Buffer.from(context));
  const body = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return `${VERSION}:${Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64")}`;
}

export function decryptSecret(stored: string, context: string, key: string | undefined = process.env.QAPHELA_SECRET_KEY): string {
  const bytes = keyFrom(key);
  const [version, data = ""] = stored.split(":");
  const raw = Buffer.from(data, "base64");
  // The reason is not passed on: it would say nothing useful, and error texts end up in logs.
  const unreadable = new VaultError("The saved credential cannot be read with this QAPHELA_SECRET_KEY. Edit the identity and enter the credential again.");
  if (version !== VERSION || raw.length < 29) throw unreadable;
  try {
    const decipher = createDecipheriv("aes-256-gcm", bytes, raw.subarray(0, 12), { authTagLength: 16 });
    decipher.setAAD(Buffer.from(context));
    decipher.setAuthTag(raw.subarray(12, 28));
    return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString("utf8");
  } catch {
    throw unreadable;
  }
}
