import { z } from "zod";
import { getDb } from "@/db/client";
import { scanSbomDocument } from "@/db/queries";

export const dynamic = "force-dynamic";

const Params = z.object({ id: z.uuid() });

/** A scan's list of packages, as a CycloneDX file to save. It was cleaned of credentials before it was stored. */
export async function GET(_request: Request, context: { params: Promise<{ id: string }> }) {
  const params = Params.safeParse(await context.params);
  if (!params.success) return Response.json({ error: "Bad request." }, { status: 400 });
  const document = await scanSbomDocument(getDb(), params.data.id);
  if (!document) return Response.json({ error: "This scan has no list of packages." }, { status: 404 });
  return new Response(JSON.stringify(document, null, 2), {
    headers: {
      "content-type": "application/vnd.cyclonedx+json; charset=utf-8",
      "content-disposition": `attachment; filename="sbom-${params.data.id.slice(0, 8)}.cdx.json"`,
      "x-content-type-options": "nosniff",
      "cache-control": "no-store",
    },
  });
}
