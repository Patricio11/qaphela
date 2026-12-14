import { z } from "zod";
import { getDb } from "@/db/client";
import { scanProgress } from "@/db/queries";
import { toScanProgress } from "@/lib/scan/progress";

export const dynamic = "force-dynamic";

const Params = z.object({ id: z.uuid() });
const Query = z.object({ after: z.coerce.number().int().min(0).default(0) });

/** A scan's status, steps, and the log lines after `?after=<last log id seen>`. Polled by the scan page. */
export async function GET(request: Request, context: { params: Promise<{ id: string }> }) {
  const params = Params.safeParse(await context.params);
  const query = Query.safeParse({ after: new URL(request.url).searchParams.get("after") ?? undefined });
  if (!params.success || !query.success) return Response.json({ error: "Bad request." }, { status: 400 });

  const rows = await scanProgress(getDb(), params.data.id, query.data.after);
  if (!rows) return Response.json({ error: "No such scan." }, { status: 404 });
  return Response.json(toScanProgress(rows), { headers: { "cache-control": "no-store" } });
}
