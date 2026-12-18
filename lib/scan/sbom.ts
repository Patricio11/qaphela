import type { Db } from "@/db/client";
import { scanSboms } from "@/db/schema";
import type { Clock } from "@/lib/clock";
import type { Sbom } from "@/lib/runners/syft";

/** Keep a scan's list of packages. A scan has one: a second one replaces the first. */
export async function storeSbom(db: Db, clock: Clock, scan: { scanId: string; projectId: string }, sbom: Sbom): Promise<void> {
  const row = { specVersion: sbom.specVersion, tool: sbom.toolVersion ? `syft ${sbom.toolVersion}` : "syft", packages: sbom.packages.length, files: sbom.files, document: sbom.document, createdAt: clock.now() };
  await db
    .insert(scanSboms)
    .values({ scanId: scan.scanId, projectId: scan.projectId, ...row })
    .onConflictDoUpdate({ target: scanSboms.scanId, set: row });
}
