import { and, eq } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findings, findingStatusHistory, observations } from "@/db/schema";
import type { Clock } from "@/lib/clock";
import { declaredBy } from "@/lib/engine/path-facts";
import { rate, signalsOf } from "@/lib/engine/risk";
import type { ObservationDraft } from "@/lib/engine/types";

export interface PersistTarget {
  scanId: string;
  stepId: string;
  projectId: string;
  targetId: string;
  /** The label of the identity the step was signed in as. */
  identity?: string | null;
}

export interface PersistResult {
  observations: number;
  findingsNew: number;
  findingsSeenBefore: number;
}

/**
 * Store a step's observations. Each one finds its finding by (target, fingerprint) or creates it.
 *
 * On a finding that already exists, a re-scan refreshes what the tools said (title, description,
 * severity, location) and moves `last_seen`, but never touches the triage status: a person's
 * decision sticks (Rule 6). The one exception is a finding marked fixed that is seen again. It is
 * reopened, with a history row saying why, because "fixed" would now be untrue.
 */
export async function persistObservations(db: Db, clock: Clock, target: PersistTarget, drafts: ObservationDraft[]): Promise<PersistResult> {
  const result: PersistResult = { observations: 0, findingsNew: 0, findingsSeenBefore: 0 };
  const counted = new Set<string>();
  let last = 0;

  await db.transaction(async (tx) => {
    for (const draft of drafts) {
      const seenAs = draft.seenAs === undefined ? (target.identity ?? null) : draft.seenAs;
      // Each a moment after the one before: which came first decides whose evidence a finding shows.
      last = Math.max(last + 1, clock.now().getTime());
      const now = new Date(last);
      const [existing] = await tx
        .select({ id: findings.id, status: findings.status, lastSeenScanId: findings.lastSeenScanId, cvssVector: findings.cvssVector, knownExploited: findings.knownExploited, epss: findings.epss, verification: findings.verification, restsOn: findings.restsOn })
        .from(findings)
        .where(and(eq(findings.targetId, target.targetId), eq(findings.fingerprint, draft.fingerprint)))
        .limit(1);

      // The severity is rated from what the draft says and, where the draft says nothing of a signal, from what the
      // finding already holds: a scan that could not look something up takes no rating away (lib/engine/risk.ts).
      const rated = rate(signalsOf(draft, existing));
      const described = {
        title: draft.title,
        category: draft.category,
        cwe: draft.cwe,
        severity: rated.severity,
        severityReasons: rated.reasons,
        baseSeverity: draft.severity,
        baseSeverityReasons: draft.severityReasons,
        confidence: draft.confidence,
        location: draft.location,
        description: draft.description,
        remediation: draft.remediation,
        references: draft.references,
        ...(draft.cvssVector ? { cvssVector: draft.cvssVector } : {}),
        ...(draft.verification ? { verification: draft.verification } : {}),
        // Only when the catalogue was looked up: a scan that could not fetch it takes no mark away.
        ...(draft.knownExploited !== undefined ? { knownExploited: draft.knownExploited } : {}),
        ...(draft.epss !== undefined ? { epss: draft.epss } : {}),
        ...(draft.restsOn ? { restsOn: draft.restsOn } : {}),
        // Only when it could be told: a scan that could not read the source says nothing new about it.
        ...(draft.imported ? { imported: draft.imported } : {}),
      };

      let findingId: string;
      if (existing) {
        findingId = existing.id;
        const reopened = existing.status === "fixed";
        // Seen already in this scan without signing in: that is the simpler place to look, so it stays.
        const seenSignedOut = seenAs !== null && existing.lastSeenScanId === target.scanId;
        await tx
          .update(findings)
          // Its words stay. But a check that proved it signed in has proved it: that is not lost because a visitor's check saw it first.
          .set({ ...(seenSignedOut ? (draft.verification === "verified" ? { verification: "verified" as const } : {}) : described), lastSeenScanId: target.scanId, updatedAt: now, ...(reopened ? { status: "new" as const } : {}) })
          .where(eq(findings.id, existing.id));
        if (reopened) {
          await tx.insert(findingStatusHistory).values({
            projectId: target.projectId,
            findingId,
            fromStatus: "fixed",
            toStatus: "new",
            note: "Reopened automatically: a scan found it again after it was marked fixed.",
            userId: null,
            at: now,
          });
        }
        if (!counted.has(findingId)) result.findingsSeenBefore++;
      } else {
        const [created] = await tx
          .insert(findings)
          .values({
            ...described,
            projectId: target.projectId,
            targetId: target.targetId,
            fingerprint: draft.fingerprint,
            firstSeenScanId: target.scanId,
            lastSeenScanId: target.scanId,
            createdAt: now,
            updatedAt: now,
          })
          .returning({ id: findings.id });
        if (!created) throw new Error("Could not store a finding.");
        findingId = created.id;
        result.findingsNew++;
      }
      counted.add(findingId);

      await tx.insert(observations).values({
        projectId: target.projectId,
        findingId,
        scanId: target.scanId,
        stepId: target.stepId,
        tool: draft.tool,
        ruleId: draft.ruleId,
        toolSeverity: draft.toolSeverity,
        evidence: draft.evidence,
        identity: seenAs,
        // What the check said itself, or what the table says of its rule (lib/engine/path-facts.ts).
        facts: draft.facts ?? declaredBy(draft.ruleId, draft.location) ?? null,
        createdAt: now,
      });
      result.observations++;
    }
  });

  return result;
}
