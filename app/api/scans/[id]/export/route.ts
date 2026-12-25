import { z } from "zod";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { logAction } from "@/lib/audit";
import { systemClock } from "@/lib/clock";
import { notTestedCsv, toCsv } from "@/lib/report/csv";
import { loadScanReport } from "@/lib/report/load";
import { toSarif } from "@/lib/report/sarif";
import { fileName, type ScanReport } from "@/lib/report/scan-report";

export const dynamic = "force-dynamic";

const Params = z.object({ id: z.uuid() });
const FORMATS = ["json", "sarif", "csv", "not-tested"] as const;
type Format = (typeof FORMATS)[number];

const WRITERS: Record<Format, { type: string; name: (report: ScanReport) => string; body: (report: ScanReport) => string }> = {
  json: { type: "application/json; charset=utf-8", name: (report) => fileName(report, "json"), body: (report) => JSON.stringify(report, null, 2) },
  sarif: { type: "application/sarif+json; charset=utf-8", name: (report) => fileName(report, "sarif"), body: (report) => JSON.stringify(toSarif(report), null, 2) },
  csv: { type: "text/csv; charset=utf-8", name: (report) => fileName(report, "csv"), body: toCsv },
  "not-tested": { type: "text/csv; charset=utf-8", name: (report) => fileName(report, "not-tested.csv"), body: notTestedCsv },
};

/**
 * The report of a scan as a file to save: JSON, SARIF, or CSV. Every one is written from the same
 * report object as the page that prints, and every download is a row in the audit log.
 */
export async function GET(request: Request, context: { params: Promise<{ id: string }> }) {
  const params = Params.safeParse(await context.params);
  const format = FORMATS.find((one) => one === new URL(request.url).searchParams.get("format"));
  if (!params.success || !format) return Response.json({ error: "Bad request. The format is one of: json, sarif, csv, not-tested." }, { status: 400 });
  const db = getDb();
  const loaded = await loadScanReport(db, systemClock, params.data.id);
  if (!loaded) return Response.json({ error: "There is no report for this: it is no scan of a target, or it has not ended." }, { status: 404 });
  const { report, projectId } = loaded;
  const writer = WRITERS[format];
  await logAction(db, systemClock, { action: "report.exported", subjectType: "scan", subjectId: report.scan.id, projectId, userId: LOCAL_USER_ID, detail: { format, findings: report.totals.findings, notTested: report.notTested.length } });
  return new Response(writer.body(report), {
    headers: {
      "content-type": writer.type,
      "content-disposition": `attachment; filename="${writer.name(report)}"`,
      "x-content-type-options": "nosniff",
      "cache-control": "no-store",
    },
  });
}
