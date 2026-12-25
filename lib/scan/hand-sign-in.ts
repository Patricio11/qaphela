import { and, eq } from "drizzle-orm";
import { scanIdentities, targets } from "@/db/schema";
import { findBrowser, HandSignInError, openSignIn } from "@/lib/identities/browser";
import { byContainer } from "@/lib/containment/verify";
import { encryptSecret, identityContext, VaultError } from "@/lib/vault";
import { runIdentityCheck } from "./identity-check";
import type { ScanDeps } from "./run-scan";

const OPEN_FOR_MS = 10 * 60_000;
const LOOK_EVERY_MS = 500;

class Cancelled extends Error {}

/**
 * Open a window, let a person sign in, keep the session, then check it the way a scan would use it:
 * through the proxy. The outcome is written to the identity; never throws.
 *
 * The session is saved as soon as it is read. The end of the browser, which can take long on a busy
 * computer, is waited for afterwards: its profile holds the session and is deleted before this returns.
 */
export async function runHandSignIn(deps: ScanDeps, identityId: string): Promise<void> {
  let tidied: Promise<void> = Promise.resolve();
  try {
    await signInAndCheck(deps, identityId, (one) => (tidied = one));
  } finally {
    await tidied;
  }
}

async function signInAndCheck(deps: ScanDeps, identityId: string, opened: (tidied: Promise<void>) => void): Promise<void> {
  const { db, clock } = deps;
  const me = eq(scanIdentities.id, identityId);
  const [identity] = await db.update(scanIdentities).set({ handSignIn: "open" }).where(and(me, eq(scanIdentities.handSignIn, "asked"))).returning();
  if (!identity) return; // cancelled before the window opened
  try {
    const [target] = await db.select({ baseUrl: targets.baseUrl, containerName: targets.containerName }).from(targets).where(eq(targets.id, identity.targetId)).limit(1);
    const origin = target ? new URL(target.baseUrl).origin : "";
    if (identity.origin !== origin) throw new HandSignInError("The target's address has changed. Edit the identity and save it again first.");
    if (target && byContainer(target)) throw new HandSignInError("This target is a container on a network of its own, and a browser on this computer cannot open it. Use another way to sign in.");
    const browser = findBrowser();
    if (!browser) throw new HandSignInError("No Chrome or Edge was found on this computer. Install one, or set QAPHELA_BROWSER in .env to another Chromium.");

    const window = openSignIn({
      browser,
      origin,
      startUrl: origin + (identity.settings.loginPath ?? "/"),
      checkUrl: origin + identity.settings.checkPath,
      async done({ closed }) {
        const until = clock.now().getTime() + OPEN_FOR_MS;
        while (!closed.aborted) {
          const [now] = await db.select({ state: scanIdentities.handSignIn }).from(scanIdentities).where(me).limit(1);
          if (now?.state === "save") return;
          if (now?.state !== "open") throw new Cancelled();
          if (clock.now().getTime() > until) throw new HandSignInError("The window was open for 10 minutes, so it was closed. Nothing was kept.");
          await new Promise((resolve) => setTimeout(resolve, LOOK_EVERY_MS));
        }
      },
    });
    opened(window.tidied);
    const session = await window.session;
    // Only if it is still the same identity for the same address: it can have been edited meanwhile.
    const [kept] = await db
      .update(scanIdentities)
      .set({ secret: encryptSecret(JSON.stringify(session), identityContext(identity.id, origin)), handSignIn: null, checkRequestedAt: clock.now() })
      .where(and(me, eq(scanIdentities.origin, origin), eq(scanIdentities.kind, "browser")))
      .returning({ id: scanIdentities.id });
    if (!kept) throw new HandSignInError("The identity was changed while the window was open. Sign in again.");
  } catch (error) {
    if (error instanceof Cancelled) {
      await db.update(scanIdentities).set({ handSignIn: null }).where(me);
      return;
    }
    const known = error instanceof HandSignInError || error instanceof VaultError;
    // Only the name: a message from the browser could quote what it was working on.
    if (!known) console.error("[hand-sign-in]", error instanceof Error ? error.name : "failed");
    await db
      .update(scanIdentities)
      .set({ handSignIn: null, lastLoginAt: clock.now(), lastLoginOk: false, lastLoginNote: known ? error.message : "The browser window stopped working. Nothing was kept." })
      .where(me);
    return;
  }
  await runIdentityCheck(deps, identityId);
}
