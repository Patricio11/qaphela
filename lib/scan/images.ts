import { eq } from "drizzle-orm";
import type Docker from "dockerode";
import type { Db } from "@/db/client";
import { type ImageRecord, scans } from "@/db/schema";
import { imageStatus } from "@/lib/docker/client";
import type { PinnedImage } from "@/lib/docker/images";
import { StepError } from "./steps";

/**
 * Record exactly which images a scan is about to use, by pinned reference and resolved image id
 * (Rule 8), and stop with a useful sentence if one is not on this machine.
 */
export async function recordImages(db: Db, docker: Docker, scanId: string, images: PinnedImage[]): Promise<void> {
  const statuses = await Promise.all(images.map((image) => imageStatus(image, docker)));
  const imageSet: ImageRecord[] = statuses.map((s) => ({ key: s.key, ref: s.ref, id: s.id }));
  await db.update(scans).set({ imageSet }).where(eq(scans.id, scanId));
  const missing = statuses.filter((s) => !s.present);
  if (missing.length > 0) {
    throw new StepError(
      `Missing image: ${missing.map((m) => m.label).join(", ")}. Pull it on the Integrations screen, or run \`npm run images:build\` for a Qaphela image.`,
    );
  }
}
