import { eq } from "drizzle-orm";
import type { Db } from "@/db/client";
import { scanIdentities } from "@/db/schema";
import type { Clock } from "@/lib/clock";
import type { EgressProxy } from "@/lib/scan/egress";
import { decryptSecret, identityContext, otpContext } from "@/lib/vault";

export class SignInError extends Error {}

/**
 * Sign a saved identity in through a running egress proxy, and record how it went. The credential is
 * decrypted here, handed to the proxy on its stdin, and kept nowhere. Returns the proxy address that
 * sends requests as this identity, and the address that proved it.
 */
export async function signIn(db: Db, clock: Clock, proxy: EgressProxy, identityId: string, baseUrl: string): Promise<{ proxyUrl: string; note: string; checkUrl: string }> {
  const [identity] = await db.select().from(scanIdentities).where(eq(scanIdentities.id, identityId)).limit(1);
  if (!identity) throw new SignInError("This identity has been removed.");
  const finish = (ok: boolean, note: string) =>
    db.update(scanIdentities).set({ lastLoginAt: clock.now(), lastLoginOk: ok, lastLoginNote: note, checkRequestedAt: null }).where(eq(scanIdentities.id, identity.id));
  try {
    const origin = new URL(baseUrl).origin;
    if (identity.origin !== origin) throw new SignInError(`The credential was saved for ${identity.origin}, not ${origin}, so it was not sent. Edit the identity and enter it again.`);
    const secret = decryptSecret(identity.secret, identityContext(identity.id, identity.origin));
    const otpSecret = identity.otpSecret ? decryptSecret(identity.otpSecret, otpContext(identity.id, identity.origin)) : undefined;
    const proxyUrl = await proxy.signIn({ id: identity.id, label: identity.label, origin, kind: identity.kind, ...identity.settings, secret, otpSecret });
    const note = `Signed in, and ${identity.settings.checkPath} confirms it.`;
    await finish(true, note);
    return { proxyUrl, note, checkUrl: origin + identity.settings.checkPath };
  } catch (error) {
    const message = error instanceof Error ? error.message : "The sign-in failed.";
    await finish(false, message);
    throw new SignInError(message);
  }
}
