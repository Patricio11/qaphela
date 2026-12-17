import { execFileSync } from "node:child_process";
import path from "node:path";
import { eq } from "drizzle-orm";
import type { Db } from "@/db/client";
import { targets } from "@/db/schema";
import { systemClock } from "@/lib/clock";
import { planDigest } from "@/lib/containment/approval";
import type { ApprovalInput } from "@/lib/containment/approval-words";
import { changePlanOf } from "@/lib/containment/check";
import type { Containment } from "@/lib/containment/rules";
import { ISOLATED } from "@/lib/containment/rules-words";
import { IMAGES } from "@/lib/docker/images";

/** For the tests that need a target that is contained, or a worker that is told so. */

export const docker = (...args: string[]) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, MSYS_NO_PATHCONV: "1" } }).trim();
const quietly = (...args: string[]) => {
  try {
    docker(...args);
  } catch {
    // It was not there.
  }
};

/** Containers on one network that leads nowhere. Everything in it carries the label of this group and is removed by it. */
export class ContainedGroup {
  readonly name: string;
  constructor(name: string) {
    this.name = name;
  }

  start(isolated = true): void {
    this.stop();
    docker("network", "create", "--internal", ...(isolated ? ["-o", `${ISOLATED}=isolated`] : []), "--label", `qaphela.e2e=${this.name}`, this.name);
  }
  /** A fixture of ours, run by the Node of the proxy image. The folder is mounted read-only. */
  fixture(container: string, script: string, ...args: string[]): void {
    this.run(container, ["-v", `${path.resolve("tests/fixtures")}:/fixtures:ro`, "--entrypoint", "node"], IMAGES.egressProxy.ref, `/fixtures/${script}`, ...args);
  }
  run(container: string, options: string[], image: string, ...args: string[]): void {
    docker("run", "-d", "--name", container, "--network", this.name, "--label", `qaphela.e2e=${this.name}`, ...options, image, ...args);
  }
  stop(): void {
    const own = docker("ps", "-aq", "--filter", `label=qaphela.e2e=${this.name}`).split(/\s+/).filter(Boolean);
    if (own.length > 0) quietly("rm", "-f", ...own);
    quietly("network", "rm", this.name);
  }
}

/** What an app in a container answers on a port that only the container itself can reach. */
export const insideJson = <T>(container: string, url: string): T => JSON.parse(docker("exec", container, "node", "-e", `fetch(${JSON.stringify(url)}).then((r) => r.text()).then((t) => process.stdout.write(t))`)) as T;

/**
 * For the tests of what comes after the check, with an app in the test itself: a stand-in that says yes.
 * Only `runScan` takes one, and only from its caller. The worker of the product has no way to be given it.
 */
export const STAND_IN = "stand-in";
export const standIn = (over: Partial<Containment> = {}): Containment => ({ ok: true, at: systemClock.now().toISOString(), container: STAND_IN, group: [STAND_IN], checks: [{ id: "container", ok: true, detail: "A stand-in of a test." }], fingerprint: "a".repeat(64), ...over });

/** Give the target the stand-in, and a person's yes to what it would change. */
export async function approvalOf(db: Db, targetId: string): Promise<ApprovalInput> {
  const [target] = await db.update(targets).set({ containerName: STAND_IN, containment: standIn() }).where(eq(targets.id, targetId)).returning();
  if (!target) throw new Error("no target");
  return { plan: planDigest(await changePlanOf(db, target)), fingerprint: standIn().fingerprint ?? "", noRealData: true, approved: true };
}
